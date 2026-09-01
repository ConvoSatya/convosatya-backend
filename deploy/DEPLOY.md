# Deploying the ConvoSatya backend to AWS

Containerized FastAPI backend (FAUST + OSM) on **ECS Fargate** with a **keyless
IAM task role** for S3 (avatars). App Runner is covered as a simpler alternative
at the end. Same `Dockerfile` and IAM policy work for both.

> ⚠️ **Run exactly one instance / one worker.** OSM serializes per-user Google
> Drive database access with an **in-process** asyncio lock. A second
> worker/process/task can corrupt a user's DB. Keep ECS `desiredCount = 1`
> (or App Runner max instances = 1) until a distributed lock is added.

---

## 0. Prerequisites

- AWS CLI v2 + Docker installed and `aws configure` done.
- Variables used below (set to your values):

```bash
export AWS_REGION=us-east-1
export ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
export AVATAR_BUCKET=convosatya-avatars
export ECR_REPO=convosatya-backend
```

---

## 1. Build & smoke-test the image

```bash
docker build -t $ECR_REPO:latest .

# quick local check (uses your local .env; Ctrl+C to stop)
docker run --rm -p 8000:8000 --env-file .env $ECR_REPO:latest
curl localhost:8000/        # -> {"ok": true, ...}
```

The image is `linux/arm64` friendly (cheaper Graviton Fargate). If you build on
an x86 machine for ARM Fargate, add `--platform linux/arm64` to `docker build`
(or just set Fargate `cpuArchitecture` to `X86_64` in the task def).

---

## 2. Push to ECR

```bash
aws ecr create-repository --repository-name $ECR_REPO --region $AWS_REGION

aws ecr get-login-password --region $AWS_REGION \
  | docker login --username AWS --password-stdin \
    $ACCOUNT_ID.dkr.ecr.$AWS_REGION.amazonaws.com

docker tag $ECR_REPO:latest \
  $ACCOUNT_ID.dkr.ecr.$AWS_REGION.amazonaws.com/$ECR_REPO:latest
docker push $ACCOUNT_ID.dkr.ecr.$AWS_REGION.amazonaws.com/$ECR_REPO:latest
```

---

## 3. S3 bucket + CloudFront (avatars)

```bash
aws s3api create-bucket --bucket $AVATAR_BUCKET --region $AWS_REGION
# keep the bucket PRIVATE — block all public access
aws s3api put-public-access-block --bucket $AVATAR_BUCKET \
  --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```

Then create a **CloudFront distribution** with the bucket as origin using
**Origin Access Control (OAC)** so the private bucket is only reachable through
CloudFront. CloudFront's domain (`https://dxxxx.cloudfront.net`) becomes
`AVATAR_CDN_BASE_URL`. (Console: CloudFront → Create distribution → S3 origin →
"Origin access control settings" → it generates the bucket policy to paste.)

---

## 4. RDS Postgres

Create a **PostgreSQL RDS** instance (e.g. `db.t4g.micro`, single-AZ to start) in
the **same VPC** as the Fargate service, in **private subnets**. Its security
group should allow inbound `5432` **only** from the backend's security group.
Build the `DATABASE_URL` (`postgresql://user:pass@host:5432/dbname`) — it goes in
SSM in the next step. The app's `init_*` functions create the schema on first
boot, so no manual migration is needed (you're wiping pre-launch anyway).

---

## 5. Secrets → SSM Parameter Store

Store every secret as a `SecureString` under `/convosatya/`. The task definition
references these by name (see `ecs-task-definition.json`).

```bash
put() { aws ssm put-parameter --name "/convosatya/$1" --type SecureString \
        --value "$2" --overwrite --region $AWS_REGION; }

put DATABASE_URL                 "postgresql://...";
put FAUST_STATE_ENCRYPTION_KEY   "...";
put FAUST_DRIVE_TOKEN_KEY        "...";   # also encrypts OSM DBs + avatars-IAM unrelated
put FAUST_DRIVE_BACKUP_KEY       "...";
put FAUST_FRONTEND_SHARED_SECRET "...";
put FAUST_ADMIN_API_KEY          "...";
put GOOGLE_DRIVE_CLIENT_ID       "...";
put GOOGLE_DRIVE_CLIENT_SECRET   "...";
put GOOGLE_DRIVE_REDIRECT_URI    "https://api.YOURDOMAIN/drive/oauth/callback";
put GOOGLE_AUTH_REDIRECT_URI     "https://YOURFRONTEND/api/auth/google/callback";
put RESEND_API_KEY               "...";
put OPENAI_API_KEY               "...";
put SERPER_CLOUD_API_KEY         "...";
```

Add any other keys your `.env` uses (e.g. `OLLAMA_*`, `EMAIL_VERIFICATION_TTL_MIN`)
either as SSM secrets or as plain `environment` entries in the task def.
**Note:** `AVATAR_S3_*` are **not** secrets — they're plain env in the task def,
and there are intentionally no AWS access keys (the task role provides them).

---

## 6. IAM roles

Two roles:

**Task role** (`convosatya-backend-task-role`) — what your app code assumes at
runtime; this is how boto3 reaches S3 keylessly. Attach the policy in
`iam-task-role-policy.json` (replace `REPLACE_AVATAR_BUCKET`).

```bash
sed "s/REPLACE_AVATAR_BUCKET/$AVATAR_BUCKET/" deploy/iam-task-role-policy.json > /tmp/avatar-policy.json
aws iam create-role --role-name convosatya-backend-task-role \
  --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
aws iam put-role-policy --role-name convosatya-backend-task-role \
  --policy-name avatar-s3 --policy-document file:///tmp/avatar-policy.json
```

**Execution role** (`convosatya-backend-execution-role`) — lets ECS pull the
image and read your SSM secrets. Same trust policy as above, plus:

- managed policy `AmazonECSTaskExecutionRolePolicy`
- an inline policy allowing `ssm:GetParameters` (and `kms:Decrypt` if you used a
  customer KMS key) on `arn:aws:ssm:REGION:ACCOUNT:parameter/convosatya/*`.

---

## 7. Register the task definition & create the service

Edit `deploy/ecs-task-definition.json`, replacing every `REPLACE_*` placeholder
(account id, region, bucket, CloudFront domain, role ARNs, image tag). Then:

```bash
aws logs create-log-group --log-group-name /ecs/convosatya-backend --region $AWS_REGION
aws ecs register-task-definition --cli-input-json file://deploy/ecs-task-definition.json --region $AWS_REGION

aws ecs create-cluster --cluster-name convosatya --region $AWS_REGION
```

Create the **service** behind an **Application Load Balancer** for HTTPS:

- ALB in public subnets, target group → port `8000`, health check path `/`.
- ACM certificate for `api.YOURDOMAIN`; HTTPS listener → target group.
- Service: `desiredCount = 1`, awsvpc networking in the **private** subnets, the
  task's security group allowed outbound to RDS:5432 and inbound from the ALB SG.

(Console "Create service" wires the ALB/target group/health check; or use
`aws ecs create-service` with `--load-balancers`.)

---

## 8. Wire up DNS + the rest

- Point `api.YOURDOMAIN` (Route 53) at the ALB.
- **Frontend:** set `FAUST_BACKEND_URL=https://api.YOURDOMAIN` in
  `convosatya-website/.env.local` (and your Vercel project env).
- **Google OAuth:** add the new `GOOGLE_DRIVE_REDIRECT_URI` and
  `GOOGLE_AUTH_REDIRECT_URI` to your Google Cloud OAuth client's authorized
  redirect URIs.
- Set `AVATAR_S3_BUCKET` / `AVATAR_S3_REGION` / `AVATAR_CDN_BASE_URL` (already in
  the task def env). Leaving the bucket blank disables avatars gracefully.

---

## Updating later

```bash
docker build -t $ECR_REPO:latest .
docker tag  $ECR_REPO:latest $ACCOUNT_ID.dkr.ecr.$AWS_REGION.amazonaws.com/$ECR_REPO:latest
docker push $ACCOUNT_ID.dkr.ecr.$AWS_REGION.amazonaws.com/$ECR_REPO:latest
aws ecs update-service --cluster convosatya --service convosatya-backend \
  --force-new-deployment --region $AWS_REGION
```

---

## Alternative: AWS App Runner (simpler, also keyless)

If you don't want to manage an ALB/VPC, App Runner gives you a container → HTTPS
URL with far less setup, and still supports a keyless **instance role**:

1. Push the image to ECR (steps 1–2).
2. App Runner → Create service → source = your ECR image, port `8000`.
3. **Instance role** = `convosatya-backend-task-role` (the S3 policy above) →
   keyless boto3.
4. Add env vars (`AVATAR_S3_*`, etc.) and reference SSM/Secrets Manager values
   for secrets in the service config.
5. **Autoscaling: set min = max = 1** (the OSM single-instance rule).
6. For private RDS, attach a **VPC connector** so App Runner can reach the DB.

Health check path: `/`. Trade-off vs ECS: less control/cheaper to operate, but a
small always-on cost and slightly less networking flexibility.
