import { launchPuppeteer } from "crawlee";
import fs from "fs/promises";
import path from "path";
import { setTimeout as sleep } from "node:timers/promises";

async function ensureDirForFile(filePath) {
  const dir = path.dirname(filePath);
  await fs.mkdir(dir, { recursive: true });
}

function normalizeText(s) {
  return (s || "")
    .replace(/\r/g, "")
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function deriveArtifactPath(screenshotPath, suffix) {
  // If screenshotPath ends with .png, replace it; else append suffix
  if (/\.png$/i.test(screenshotPath)) return screenshotPath.replace(/\.png$/i, suffix);
  return `${screenshotPath}${suffix}`;
}

async function main() {
  const url = process.argv[2];
  const screenshotPath = process.argv[3];

  if (!url || !screenshotPath) {
    console.error("Usage: node crawler.js <url> <screenshot_path>");
    process.exit(1);
  }

  const artifactPath = deriveArtifactPath(screenshotPath, "_page.json");

  await ensureDirForFile(screenshotPath);
  await ensureDirForFile(artifactPath);

  let browser;
  let page;

  try {
    browser = await launchPuppeteer({
      launchOptions: { headless: "new" },
    });

    page = await browser.newPage();
    await page.setViewport({ width: 1280, height: 720 });

    // domcontentloaded is typically less fragile than networkidle2 on tracker-heavy pages
    await page.goto(url, { waitUntil: "domcontentloaded", timeout: 60000 });

    // give SPAs a moment to hydrate
    await sleep(1500);

    const finalUrl = page.url();
    const title = await page.title();

    // Extract both:
    // - visible_text: what the user sees (body.innerText)
    // - focused_text: best-effort “main content” text (main/article/role=main/#content/form)
    const { visibleText, focusedText } = await page.evaluate(() => {
      const pick = (sel) => document.querySelector(sel);

      const body = document.body;
      const root =
        pick("main") ||
        pick("article") ||
        pick('div[role="main"]') ||
        pick("#content") ||
        pick("form") ||
        body;

      const cleanCloneText = (node) => {
        if (!node) return "";

        const clone = node.cloneNode(true);

        // remove non-content elements
        clone.querySelectorAll("script,style,noscript,header,footer,nav,aside").forEach((el) => el.remove());

        // remove dropdown option lists (country codes etc.)
        clone.querySelectorAll("select, option, datalist").forEach((el) => el.remove());

        // innerText on detached nodes can be inconsistent; fall back to textContent
        return clone.innerText || clone.textContent || "";
      };

      return {
        visibleText: body ? (body.innerText || "") : "",
        focusedText: cleanCloneText(root),
      };
    });

    // Screenshot
    await page.screenshot({ path: screenshotPath, fullPage: true });

    // Save artifact
    const artifact = {
      source_url: url,
      final_url: finalUrl,
      title: title || "",
      visible_text: normalizeText(visibleText),
      focused_text: normalizeText(focusedText),
      extracted_at: new Date().toISOString(),
    };

    await fs.writeFile(artifactPath, JSON.stringify(artifact, null, 2), "utf-8");

    console.log(`Screenshot saved to ${screenshotPath}`);
    console.log(`Page artifact saved to ${artifactPath}`);
  } catch (err) {
    console.error("Crawler error:", err);
    process.exit(1);
  } finally {
    try {
      if (page) await page.close();
    } catch {}
    try {
      if (browser) await browser.close();
    } catch {}
  }
}

main();