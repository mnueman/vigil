import { createApp } from "./app";
import { loadConfig } from "./config";

function main(): void {
  const config = loadConfig();
  const app = createApp(config);
  app.listen(config.port, () => {
    // eslint-disable-next-line no-console
    console.log(JSON.stringify({ msg: "gateway listening", port: config.port, env: config.env }));
  });
}

main();
