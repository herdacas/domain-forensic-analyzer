# mistral-chat

Minimale Chat-Web-App, die die [offizielle Mistral TypeScript SDK](https://github.com/mistralai/client-ts) (`@mistralai/mistralai`) aufruft. Modell: `mistral-small-latest`. Der API-Key verlässt den Server nicht — das Frontend spricht nur mit dem lokalen `/api/chat`-Endpunkt.

## Voraussetzungen

- Node.js >= 20
- Ein Mistral API-Key (console.mistral.ai)

## Installation

```bash
cd mistral-chat
npm install
```

## Konfiguration

```bash
cp .env.example .env
# .env bearbeiten und MISTRAL_API_KEY eintragen
```

Alternativ ohne `.env`:

```bash
export MISTRAL_API_KEY=dein-mistral-api-key
```

## Lokales Ausführen

Entwicklung (mit automatischem Neu Laden):

```bash
npm run dev
```

Production-Build:

```bash
npm run build
npm start
```

Danach im Browser öffnen: http://localhost:3000

## Struktur

- `server.ts` — Node-HTTP-Server: liefert die Chat-UI aus und leitet Nachrichten an die Mistral-API weiter (API-Key nur serverseitig via `MISTRAL_API_KEY`).
- `public/index.html` — einfache Chat-Oberfläche (Vanilla JS), sendet den Gesprächsverlauf an `POST /api/chat`.
