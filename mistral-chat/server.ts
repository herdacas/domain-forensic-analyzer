import "dotenv/config";
import http from "node:http";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Mistral } from "@mistralai/mistralai";

const PORT = Number(process.env.PORT ?? 3000);
const MODEL = "mistral-small-latest";

if (!process.env.MISTRAL_API_KEY) {
  console.warn("WARNUNG: MISTRAL_API_KEY ist nicht gesetzt - /api/chat wird fehlschlagen.");
}

const client = new Mistral({ apiKey: process.env.MISTRAL_API_KEY });

interface ChatMessage {
  role: "system" | "user" | "assistant";
  content: string;
}

const here = path.dirname(fileURLToPath(import.meta.url));
async function loadIndexHtml(): Promise<string> {
  const candidates = [path.join(here, "public", "index.html"), path.join(here, "..", "public", "index.html")];
  for (const candidate of candidates) {
    try {
      return await readFile(candidate, "utf8");
    } catch {
      // nächstes Verzeichnis probieren (tsc legt server.js nach dist/)
    }
  }
  throw new Error("public/index.html nicht gefunden");
}
const indexHtml = await loadIndexHtml();

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(body));
}

async function handleChat(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
  if (!process.env.MISTRAL_API_KEY) {
    sendJson(res, 500, { error: "MISTRAL_API_KEY fehlt auf dem Server." });
    return;
  }

  let raw = "";
  for await (const chunk of req) {
    raw += chunk;
  }

  let messages: ChatMessage[];
  try {
    const parsed: unknown = JSON.parse(raw);
    const candidate = (parsed as { messages?: unknown }).messages;
    if (
      !Array.isArray(candidate) ||
      candidate.length === 0 ||
      candidate.some(
        (m) =>
          typeof m !== "object" ||
          m === null ||
          !["system", "user", "assistant"].includes((m as ChatMessage).role) ||
          typeof (m as ChatMessage).content !== "string",
      )
    ) {
      throw new Error("invalid messages");
    }
    messages = candidate as ChatMessage[];
  } catch {
    sendJson(res, 400, { error: "Ungültige Anfrage: 'messages' fehlt oder ist fehlerhaft." });
    return;
  }

  try {
    const completion = await client.chat.complete({ model: MODEL, messages });
    const content = completion.choices[0]?.message?.content ?? "";
    const reply = Array.isArray(content) ? content.map((c) => ("text" in c ? c.text : "")).join("") : content;
    sendJson(res, 200, { reply });
  } catch (err) {
    sendJson(res, 502, { error: `Mistral-API-Fehler: ${err instanceof Error ? err.message : String(err)}` });
  }
}

const server = http.createServer((req, res) => {
  if (req.method === "POST" && req.url === "/api/chat") {
    void handleChat(req, res);
  } else if (req.method === "GET" && (req.url === "/" || req.url === "/index.html")) {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(indexHtml);
  } else {
    sendJson(res, 404, { error: "Nicht gefunden." });
  }
});

server.listen(PORT, () => {
  console.log(`Chat-App läuft auf http://localhost:${PORT} (Modell: ${MODEL})`);
});
