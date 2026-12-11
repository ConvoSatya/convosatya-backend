# FAUST — Conversational Scam Detection

**An explainable agentic AI system that identifies suspicious messages and recognizes scam patterns as conversations unfold.**

[Product website](https://www.convosatya.com/products/faust) · [Request access / demo](https://www.convosatya.com/faust-demo) · [Research paper](https://arxiv.org/abs/2607.11707) · [Frontend repository](https://github.com/ConvoSatya/convosatya-website)

| Conversation benchmark accuracy | Single-message phishing recall | LoveFraud02 scam recall |
| :---: | :---: | :---: |
| **97.8%** | **100%** | **83 / 83 detected** |

*Results reported in the July 2026 research preprint, not live production performance. See [evaluation results](#evaluation-results) for the datasets and limitations.*

This repository contains the shared ConvoSatya backend. This README focuses on FAUST, including the research architecture and its web application implementation. The web interface lives in the separate [convosatya-website](https://github.com/ConvoSatya/convosatya-website) repository.

**Explore:** [The idea](#the-idea-in-30-seconds) · [How it works](#how-it-works) · [Architecture](#system-architecture) · [AI pipeline](#agentic-ai-architecture) · [Evaluation](#evaluation-results) · [Security](#security-and-privacy) · [Deployment](#deployment) · [Local development](#local-development)

## The idea in 30 seconds

A scam does not always begin with a malicious link. An unfamiliar person may spend several conversations building trust, establishing a false identity, or gradually introducing a financial request. Individual messages can appear harmless when read in isolation.

FAUST addresses this problem through two complementary detection paths:

- **Single-message detection (SMD):** extract and verify suspicious links, phone numbers, email addresses and claimed identities before assessing a message.
- **Conversational scam detection (CSD):** track how a conversation develops, preserve earlier warning signs and identify manipulation that may not be evident in a single message.

The system presents an evidence-based explanation and practical advice, leaving decisions in the user's hands. Its purpose is to support judgment, not to guarantee that a conversation is safe.

## How it works

The web demo lets users enter both sides of a conversation. They can also submit images or videos for analysis. Video analysis uses sampled frames rather than processing every frame or the entire audio track.

```mermaid
flowchart LR
    U[Enter conversation turn] --> M{Text or media?}
    M -->|Text| A[Analyze message]
    M -->|Image or sampled video frames| V[Vision analysis]
    V --> A
    A --> P[FAUST detection pipeline]
    P --> R[Risk assessment and explanation]
    R --> Q{User wants a report?}
    Q -->|Yes| D[Review report draft]
    D --> E[Download report package]
    Q -->|No| N[Continue conversation]
```

**Illustrative example:** A person claims to be a bank representative and later requests sensitive information. FAUST can retain the claimed identity, investigate the evolving request and check any newly supplied artifacts. If the evidence indicates a scam, the system can explain the warning signs and recommend independent verification. This is an illustration of the workflow, not a recorded benchmark result.

Try the [FAUST demo](https://www.convosatya.com/faust-demo). Access is currently gated by sign-in and invitation. The [product page](https://www.convosatya.com/products/faust) provides an overview without requiring demo access.

## System architecture

The Next.js application provides the user interface and server-side API routes. FastAPI manages the backend request, account and usage checks, conversation analysis and structured results. A shared model client handles LLM inference; verification tools provide external evidence.

```mermaid
flowchart TB
    U[User browser] -->|HTTPS| UI[Next.js / React frontend]
    UI --> BFF[Next.js server API routes]
    BFF -->|JSON + server authentication| API[FastAPI backend]
    API --> AUTH[Account and usage checks]
    AUTH --> DB[(PostgreSQL)]
    API --> STATE[Decrypt / encrypt conversation state]
    STATE --> ORCH[ConversationOrchestrator]
    ORCH --> SMD[Single-message detection]
    ORCH --> CSD[Conversation detection]
    SMD --> VERIFY[External verification tools]
    SMD --> LLM[Shared LLM client]
    CSD --> LLM
    LLM --> MODELS[Ollama or OpenAI]
    VERIFY --> SEARCH[Serper / WHOIS / HTTP / optional browser]
    API --> DRIVE[Google Drive backup and media]
    API --> REPORT[Report generation]
    API -->|Structured response| BFF
    BFF -->|Alerts and state token| UI
```

The diagram describes logical components and the intended application flow. Optional verification tools and provider availability depend on the deployment configuration.

### Request lifecycle

1. The browser submits a new turn to the Next.js route `POST /api/faust/analyze-turn`.
2. The route checks for the session cookie and forwards the request to the Python backend, adding the server-side shared secret and user identifier.
3. FastAPI checks the shared secret and active account, loads usage information and decrypts the prior conversation-state token.
4. The orchestrator processes the turn and updates the conversation state, evidence and detection history.
5. The backend updates usage and returns an encrypted state token, progress, alert and scam status. The frontend renders the findings.

Source: [`api_app.py`](api_app.py), [`cloud_demo_adapter.py`](cloud_demo_adapter.py), [frontend analysis route](https://github.com/ConvoSatya/convosatya-website/blob/main/app/api/faust/analyze-turn/route.ts) and [FAUST chat component](https://github.com/ConvoSatya/convosatya-website/blob/main/components/FaustDemoChat.tsx).

## Agentic AI architecture

FAUST uses a **custom Python orchestrator**, not a general-purpose autonomous agent framework. Specialized components have distinct responsibilities, and deterministic application logic controls their execution, state and conditions.

```mermaid
flowchart TB
    M[New conversation turn] --> O[Append to shared state]
    O --> S{Other person's turn?}
    S -->|Yes| T[Artifact Trigger]
    T --> K{Artifact detected?}
    K -->|Yes| X[Extractor]
    X --> N{New artifact?}
    N -->|Yes| V[Verifier]
    V --> F[Final Detector]
    F --> A{Suspicious result?}
    A -->|Yes| AD[Message Advice Generator]
    S -->|No| I{Investigation due?}
    K -->|No| I
    N -->|No| I
    A -->|No| I
    AD --> I
    I -->|Yes| INV[Conversation Investigator]
    INV --> SUM[Update structured summary]
    SUM --> CD[Conversation Detector]
    CD --> CA{Scam detected?}
    CA -->|Yes| CAG[Conversation Advice Generator]
    CA -->|No| I
    CAG --> I
    I -->|No| R[Return updated state and findings]
```

The message-level path runs first when eligible, followed by the conversation investigator. Both parties' messages contribute to conversational context, but only the external party's turns trigger artifact verification. The investigator may process additional eligible chunks before returning state.

| Component | Responsibility | Implementation |
|---|---|---|
| Orchestrator | Coordinate execution, state and detection history | [`orchestrator.py`](orchestrator.py) |
| Artifact Trigger | Determine whether a message warrants artifact extraction | [`artifact_trigger.py`](artifact_trigger.py) |
| Extractor | Extract URLs, contact details and claimed brands | [`extractor.py`](extractor.py) |
| Verifier | Gather domain, website, brand and contact evidence | [`verifier.py`](verifier.py) |
| Final Detector | Classify a message using its content and verification evidence | [`final_detector.py`](final_detector.py) |
| Message Advice Generator | Translate message findings into understandable advice | [`advice_generator.py`](advice_generator.py) |
| Investigator | Update summary memory and threat level | [`investigator.py`](investigator.py) |
| Conversation Detector | Assess the evolving conversation for scams | [`conversation_detector.py`](conversation_detector.py) |
| Conversation Advice Generator | Explain conversation-level risk and next steps | [`conversation_advice_generator.py`](conversation_advice_generator.py) |

### Summary-based memory and cost control

Instead of repeatedly sending the entire transcript to the investigator, FAUST passes the prior structured summary and the next chunk of messages. This preserves important earlier context, such as identity claims, behavioral changes and risk indicators, without requiring each investigation to reprocess the complete dialogue.

The investigation cadence adapts to the threat level in the summary:

| Threat level | Investigation cadence |
|---|---|
| Initial conversation | After 3 messages |
| None | Every 5 additional messages |
| Low | Every 3 additional messages |
| Medium | Every 2 additional messages |
| High | Every new message |

Previously verified artifacts are tracked to avoid unnecessary repeated checks. The cloud demo also tracks usage and enforces a message limit. The summary is a compact model input, not a claim that the entire stored conversation state is bounded: messages and execution histories are retained in the state.

### Model integration and grounding

The [`llm_client.py`](llm_client.py) module centralizes text and vision inference. It supports Ollama, OpenAI and an `auto` mode that attempts Ollama before falling back to OpenAI. Component-specific model settings can be configured through environment variables. The investigator requests structured JSON, parses the result and attempts to repair invalid output.

The verifier uses search results, domain information and available website content to ground decisions in evidence beyond an LLM's general knowledge. The browser crawler uses Node.js, Crawlee and Puppeteer; Docling is an optional document-processing dependency. The checked-in Python-only Docker image does not install the optional browser stack or Docling. Their presence in the research pipeline must not be interpreted as guaranteed availability in the deployed container.

## Tech stack and integrations

| Layer | Technologies / role |
|---|---|
| Web UI | Next.js, React, TypeScript, Tailwind CSS |
| Research interface | Streamlit prototype |
| Backend | Python, FastAPI, Uvicorn, Pydantic, REST-style JSON APIs |
| AI workflow | Custom Python orchestration, structured prompts, summary-based memory |
| Model providers | Ollama and OpenAI APIs; configurable text and vision models |
| Verification | Serper search API, Python WHOIS, HTTP requests, optional Crawlee/Puppeteer and Docling |
| Media and reporting | Vision LLMs, Pillow, PyMuPDF, ReportLab, PDF/ZIP report generation |
| Database | PostgreSQL via psycopg |
| Identity and backups | Google OAuth, Google Drive API, password hashing, email verification |
| Cloud | Vercel frontend; AWS ECS Fargate, ECR, CloudWatch; deployment guide covers RDS, ALB, S3/CloudFront and SSM |
| Delivery | Docker, GitHub Actions, AWS IAM and OIDC |
| Evaluation | Custom Python replay harness, labeled JSON data, CSV/JSON results |

**Research configuration vs. application configuration:** The cited study used DeepSeek V3.1 671B through Ollama Cloud for its main text-agent evaluation, Qwen2.5-72B-Instruct for a backend-portability comparison and Qwen3-VL 30B for optional screenshot analysis. These are the paper's experimental settings, not a guarantee of the model serving the current website. The application uses the configured provider and model at runtime.

## Dataset and evaluation methodology

FAUST was evaluated on isolated SMS messages and multi-turn conversations. The research introduces **ConScamBench-278**, a benchmark covering eight scam categories.

| Dataset | Purpose |
|---|---|
| Audited SMS dataset | Compare phishing, spam and legitimate-message classification |
| LoveFraud02 | Assess detection on 83 conversational scam cases |
| ConScamBench-278 | Assess scam detection and false alarms across 278 conversations: 128 scam and 150 legitimate |

Of the 128 scam conversations in ConScamBench-278, 110 are real-sourced and 18 are adversarial LLM-generated simulations. This separates real-sourced performance from performance on the mixed benchmark.

```mermaid
flowchart LR
    D[Labeled conversation dataset] --> R[Replay turns in order]
    R --> O[Run FAUST orchestrator]
    O --> P[Record prediction and first detection turn]
    P --> C[Compare with ground truth]
    C --> M[Metrics and error analysis]
    M --> E[CSV and JSON results]
```

The evaluation harness loads JSON conversations with a ground-truth scam label, processes messages sequentially and records the first detection from either detection path. It calculates classification metrics, summarizes performance by dataset and scam type, and exports detailed results. First-detection timing is measured in message turns, not milliseconds, and timing averages cover detected cases only.

See [`evaluation.py`](evaluation.py) and [`evaluation_scam_only.py`](evaluation_scam_only.py). The second script supports early stopping once a scam is detected.

## Evaluation results

The following results are from the [July 2026 arXiv preprint](https://arxiv.org/abs/2607.11707) (v2, Tables 3–6 and 17–18), rather than a fresh run of the current cloud application.

### Conversation-level performance

| Metric | ConScamBench-278 |
|---|---:|
| Accuracy | **97.8%** |
| Scam precision | 96.9% |
| Scam recall | 98.4% |
| F1 score | 97.7% |
| False-positive rate | 2.7% |
| False-negative rate | 1.6% |

The accuracy has a reported 95% confidence interval of 95.4–99.0%. Accuracy on the real-sourced subset (excluding the 18 simulated scams) was 97.7%.

**Confusion matrix — ConScamBench-278**

| Actual / predicted | Scam | Legitimate |
|---|---:|---:|
| Scam | 126 true positives | 2 false negatives |
| Legitimate | 4 false positives | 146 true negatives |

272 of 278 conversations were classified correctly.

### Real conversational scams and single-message phishing

- **LoveFraud02:** 83 of 83 scams detected (100% recall; 95% CI 95.6–100%). Mean first detection was at 9.06 message turns, with a median of 6. Because this corpus contains only scams, it cannot establish false-positive performance.
- **Audited SMS dataset:** the system reported 100% phishing recall, 96.9% spam recall and 98.5% legitimate-message recall. This does not mean 100% overall accuracy.

### Why the architecture matters: component ablation

The study removes one component at a time while holding the model, labels and decision prompts fixed.

| Configuration | Scam recall on ConScamBench-278 | False-positive rate |
|---|---:|---:|
| Full system | 98.4% | 2.7% |
| Without verifier | 98.4% | 6.7% |
| Without investigator / summary | 96.1% | 4.7% |
| Single-message path only | 25.0% | 0.7% |
| Conversation path only | 98.4% | 2.0% |

Removing the investigator / summary on LoveFraud02 reduced recall from 100% to 95.2% and increased mean first-detection turn from 9.06 to 13.84. Removing the verifier on ConScamBench-278 increased false alarms. The two paths address different detection needs; the single-message path does not add unique conversational recall on the full benchmark reported here.

The paper also compares bounded-window and full-transcript baselines, model portability and estimated context costs. These experiments help isolate architectural contributions rather than attributing all performance to the underlying LLM.

### User studies

Two studies (N = 100 and N = 45) investigated users' scam-related uncertainty and reception of the system. The reported System Usability Scale score is **74.7**, with a 95% confidence interval of 72.5–76.9. The pre/post study found increases in self-reported trust, confidence and perceived need for AI-assisted scam detection. The study had no control condition and measured responses immediately after use; it does not establish long-term protection or a causal improvement in fraud outcomes.

## Security and privacy

FAUST processes potentially sensitive conversation content. The cloud application implements several controls to limit exposure and manage state.

| Control | Implementation |
|---|---|
| Account access | Account registration, sign-in, Google identity integration and active-account checks |
| Password storage | Password hashing and verification in `cloud_db.py` |
| Backend access | Server-side shared-secret check on FAUST analysis endpoints |
| Conversation-state protection | Authenticated Fernet encryption of serialized state; returned to the browser as an encrypted token |
| Optional backups | Google Drive authorization, encrypted OAuth tokens and encrypted conversation snapshots |
| Media backup | Encrypted media save/restore through Drive integration |
| Credential configuration | Environment variables; AWS deployment guide uses SSM Parameter Store and IAM roles |
| Container execution | Non-root user configured in the Dockerfile |

Relevant files: [`cloud_db.py`](cloud_db.py), [`cloud_state_crypto.py`](cloud_state_crypto.py), [`cloud_drive_crypto.py`](cloud_drive_crypto.py), [`cloud_drive_backup_service.py`](cloud_drive_backup_service.py) and [`cloud_drive_media_service.py`](cloud_drive_media_service.py).

**Data boundaries:** Encryption of saved state is not end-to-end encryption of model inference. The backend decrypts state to analyze messages, and the configured model provider receives the necessary analysis inputs. Brand/contact verification may send isolated names, URLs or contact artifacts to an external search provider. Browser inspection involves requests to external sites. The current cloud implementation should not be described as fully local or as having a verified zero-retention policy. Deployment operators should review provider data-handling terms and protect credentials, logs and generated reports. Use fictional conversations for development and demonstrations.

## APIs and data management

The cloud backend provides JSON endpoints for message analysis, media analysis, account management, Drive backup and reporting.

| Backend endpoint | Purpose |
|---|---|
| `GET /` | Service health response |
| `GET /default-usage` | Default usage information |
| `POST /analyze-turn` | Analyze a new conversation turn |
| `POST /media/analyze-turn` | Analyze a media turn and update conversation state |
| `POST /report/draft` | Generate a report draft from conversation state |
| `POST /report/package` | Generate the downloadable report package |

FastAPI exposes additional account and Drive routes in [`api_app.py`](api_app.py). The public-facing web application accesses the backend through its own server routes rather than exposing its server-to-server shared secret to browser code.

**Storage responsibilities:** PostgreSQL maintains account, registration and usage records; the cloud adapter restores prior analysis state from the encrypted browser-held token. Optional encrypted Drive backups persist conversation snapshots and media. The reporting service can assemble a draft and export a PDF/evidence ZIP for the user to review. Generating a report is not the same as automatically submitting it to authorities.

## Deployment

The backend is packaged as a Docker image. GitHub Actions is configured to build it, authenticate to AWS using OpenID Connect (OIDC), publish the image to ECR and request a new ECS deployment. Vercel configuration is maintained in the frontend repository.

```mermaid
flowchart LR
    G[Commit and push to main] --> A[GitHub Actions]
    A --> B[Docker build]
    A -.->|OIDC / IAM| AWS[AWS authentication]
    B --> E[Amazon ECR]
    AWS -.-> E
    E --> F[ECS Fargate deployment]
    F --> L[CloudWatch logs]
    F --> H[Backend health check]
```

| Component | Role |
|---|---|
| Docker | Package Python 3.11 application and dependencies |
| GitHub Actions | Automate image build and deployment request |
| ECR | Store the container image |
| ECS Fargate | Run the backend container |
| CloudWatch | Collect configured container logs |
| RDS PostgreSQL | Database option in the AWS deployment guide |
| Application Load Balancer | Route requests to backend port 8000 in the documented AWS topology |
| SSM and IAM | Supply secrets and service permissions |

The checked-in task definition specifies 512 CPU units (0.5 vCPU) and 1,024 MiB memory. The Dockerfile starts one Uvicorn process on port 8000 by default. The deployment guide requires one instance and one worker for the shared backend; do not increase replica or worker counts without resolving the shared-state coordination constraint.

See [`Dockerfile`](Dockerfile), [deployment workflow](.github/workflows/deploy.yml), [ECS task definition](deploy/ecs-task-definition.json) and the [AWS deployment guide](deploy/DEPLOY.md).

These are repository configuration and documented topology, not a live infrastructure audit. A successful deployment-command step alone does not confirm that the service is healthy. The current workflow triggers on any push to `main`, including documentation-only changes, and does not show a dedicated automated test gate.

## Testing, evaluation and monitoring

| Area | Current repository implementation |
|---|---|
| Investigator checks | [`investigator_test.py`](investigator_test.py) exercises summary behavior |
| Orchestrator checks | [`orchestrator_test.py`](orchestrator_test.py) prints intermediate artifacts, verification, summaries and detection results |
| AI evaluation | [`evaluation.py`](evaluation.py) and [`evaluation_scam_only.py`](evaluation_scam_only.py) replay labeled conversations and compute metrics |
| Execution visibility | Investigation history, artifact events, verification history and detection history in conversation state |
| Error handling | API error responses, structured-output parsing/repair, model-request timeouts and optional provider fallback |
| Deployment logging | ECS `awslogs` configuration for CloudWatch |

The diagnostic scripts exercise system behavior but should not be presented as a comprehensive assertion-based test suite. The evaluation harness measures model-assisted detection quality, while application logs and state histories help investigate runtime behavior. No dedicated LangSmith or Langfuse integration is identified in the current FAUST implementation.

## Local development

### Prerequisites

- Python 3.11, Git and a virtual environment.
- An accessible Ollama or OpenAI model provider for inference.
- PostgreSQL and backend configuration for account-backed cloud functionality.
- Optional Serper credentials for search-based verification; Node.js/browser runtime for crawler checks; Docling for its optional document extraction path.
- Node.js and npm for the separate web frontend.

### 1. Clone and install backend dependencies

```bash
git clone https://github.com/ConvoSatya/convosatya-backend.git
cd convosatya-backend
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
```

On Windows PowerShell, activate with `.\.venv\Scripts\Activate.ps1` and copy the example file with `Copy-Item .env.example .env`.

### 2. Configure the application

Use `.env.example` and the [deployment guide](deploy/DEPLOY.md) as references. The example file is not an exhaustive list of every cloud integration setting. Configure only the services needed for your development scenario.

| Configuration | Purpose |
|---|---|
| `LLM_PROVIDER` | `ollama`, `openai` or `auto` |
| `OLLAMA_BASE_URL`, `OLLAMA_MODEL` | Ollama endpoint and model |
| `OPENAI_API_KEY`, `OPENAI_MODEL` | OpenAI credentials and model, when enabled |
| `SERPER_CLOUD_API_KEY` | Search-based verification, when enabled |
| `DATABASE_URL` | PostgreSQL connection |
| `FAUST_STATE_ENCRYPTION_KEY` | Fernet key for conversation state |
| `FAUST_FRONTEND_SHARED_SECRET` | Matching server-to-server secret on the backend and Next.js server |

Generate a new development-only Fernet key if necessary:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Do not commit `.env` files, keys or real conversation data. Changing the state key makes existing tokens encrypted with the old key unreadable. Google sign-in, Drive, email and avatar functionality require their own provider configuration; consult the relevant integration code and deployment guide before enabling them.

### 3. Run the backend

```bash
uvicorn api_app:app --host 127.0.0.1 --port 8000
```

Check `http://127.0.0.1:8000/` for the health response after startup. A working database and any required startup configuration must be supplied. A health response does not by itself exercise model inference or external tools.

Alternatively, the Dockerfile supports a local container smoke test:

```bash
docker build -t convosatya-backend:local .
docker run --rm --env-file .env -p 127.0.0.1:8000:8000 convosatya-backend:local
```

The container must be able to reach the configured database and model endpoints; container-local `localhost` is not the host machine. The standard image does not include all optional research dependencies.

### 4. Run the frontend

```bash
git clone https://github.com/ConvoSatya/convosatya-website.git
cd convosatya-website
npm ci
```

Create a local, uncommitted `.env.local` with `FAUST_BACKEND_URL=http://127.0.0.1:8000` and the matching `FAUST_FRONTEND_SHARED_SECRET`. Configure account and other integration settings as required by the website. Start with:

```bash
npm run dev
```

Open `http://localhost:3000`. The FAUST demo uses account authentication and may require additional setup before analysis is available.

### 5. Run diagnostic checks or evaluation

```bash
python investigator_test.py
python orchestrator_test.py
python evaluation.py --dataset_dir /path/to/labeled-json --output_dir evaluation_outputs
```

Run these from the backend repository with the necessary inference and verification configuration. They may make external service calls, consume API credits and produce conversation artifacts. Do not use real personal data or unsafe URLs in development checks.

The conversation harness expects JSON files containing lists of records with `conversation_id`, `contains_scam` and `messages`; the existing evaluation code also uses turn information and speaker labels. See [`evaluation.py`](evaluation.py) for the complete input expectations. The checked-in repository does not include the research benchmark dataset files or every experimental script described in the paper. Obtain the authorized benchmark data and matching research configuration before attempting to reproduce the published numbers. These commands are source-based setup guidance, not a verified fresh-install walkthrough.

## Repository structure

Selected FAUST-related files (other shared backend components are omitted):

```text
convosatya-backend/
├── api_app.py                         # FastAPI endpoints
├── orchestrator.py                    # Agent coordination and state
├── artifact_trigger.py                # Artifact detection gate
├── extractor.py                       # URL/contact/brand extraction
├── verifier.py                        # External evidence collection
├── final_detector.py                  # Single-message classification
├── investigator.py                    # Summary memory and adaptive scheduling
├── conversation_detector.py           # Conversation classification
├── advice_generator.py                # Message-level advice
├── conversation_advice_generator.py   # Conversation-level advice
├── llm_client.py                      # Model provider abstraction
├── media_analyzer.py                  # Image and sampled-frame video analysis
├── cloud_demo_adapter.py              # Web demo analysis adapter
├── cloud_db.py                        # PostgreSQL account and usage records
├── cloud_state_crypto.py              # Encrypted conversation-state token
├── cloud_drive_backup_service.py      # Encrypted Drive snapshots
├── report_service.py                  # Report draft and export package
├── crawler_proj/crawler.js            # Optional browser verification
├── streamlit_app.py                   # Research/demo UI
├── evaluation.py                      # Labeled conversation replay
├── evaluation_scam_only.py            # Early-stop scam evaluation
├── investigator_test.py              # Investigator diagnostic script
├── orchestrator_test.py              # Workflow diagnostic script
├── requirements.txt                  # Cloud Python dependencies
├── .env.example                      # Environment configuration example
├── Dockerfile                        # Backend container build
├── deploy/                           # AWS deployment guidance/configuration
└── .github/workflows/deploy.yml        # GitHub Actions deployment
```

Frontend source: [FAUST chat](https://github.com/ConvoSatya/convosatya-website/blob/main/components/FaustDemoChat.tsx), [demo page](https://github.com/ConvoSatya/convosatya-website/blob/main/app/faust-demo/page.tsx) and [FAUST API routes](https://github.com/ConvoSatya/convosatya-website/tree/main/app/api/faust).

## Limitations and future work

- Benchmark performance does not establish live fraud prevention, production accuracy or safety guarantees. False alarms and missed scams remain possible.
- Summary compression may omit useful details, and adaptive scheduling may delay a warning when risk changes rapidly.
- External searches, website inspections and model inference depend on provider availability and deployment configuration. Suspicious websites require careful isolation and network restrictions; a security audit is separate from this documentation.
- The paper's experiments use a controlled testbed rather than live messaging traffic. Explanation faithfulness and multilingual consistency need further evaluation.
- Video support analyzes sampled visual frames, not full video or audio. Email and voice/call detection and on-device protection are development directions, not implemented guarantees of this web demo.
- Improvements worth evaluating include automated regression tests, stronger observability, reproducible benchmark packaging and performance testing. The current shared backend has a documented single-instance constraint.

## Research and contributors

FAUST is a ConvoSatya project grounded in research at the University of New Haven.

**[An Explainable Agentic System for Detection of Conversational Scams with Summary-Based Memory](https://arxiv.org/abs/2607.11707)**  
Ahmed Omar Salim Adnan, Yogananda Manjunath and Shivanjali Khare. arXiv:2607.11707, 2026.

```bibtex
@misc{adnan2026faust,
  title         = {An Explainable Agentic System for Detection of Conversational Scams with Summary-Based Memory},
  author        = {Adnan, Ahmed Omar Salim and Manjunath, Yogananda and Khare, Shivanjali},
  year          = {2026},
  eprint        = {2607.11707},
  archivePrefix = {arXiv},
  url           = {https://arxiv.org/abs/2607.11707}
}
```

For product access and inquiries, visit [ConvoSatya](https://www.convosatya.com/products/faust).

---

*FAUST is designed to help people recognize suspicious conversations and make informed decisions. It is not a guarantee of safety or a substitute for independent verification through trusted channels.*
