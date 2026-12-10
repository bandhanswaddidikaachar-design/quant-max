import { createGameHubServer } from "./server.mjs";

const port = Number.parseInt(process.env.QUANT_MAX_PORT || "4332", 10);
const host = process.env.QUANT_MAX_BIND || "127.0.0.1";

const { server } = createGameHubServer();
server.listen(port, host, () => {
  console.log(`[quant-max] game-hub listening on http://${host}:${port}`);
});
