import { existsSync, statSync } from "node:fs";
import { join } from "node:path";

const checks = [
  { file: "../custom_components/ha_sentinel/static/dashboard/ha-sentinel.js", maxKb: 40, label: "dashboard" },
  { file: "../custom_components/ha_sentinel/static/panel/ha-sentinel-panel.js", maxKb: 120, label: "panel" }
];

for (const { file, maxKb, label } of checks) {
  const gz = join(process.cwd(), `${file}.gz`);
  const br = join(process.cwd(), `${file}.br`);
  if (!existsSync(gz) || !existsSync(br)) {
    console.error(`Missing compressed bundle (.gz/.br) for ${label}`);
    process.exit(1);
  }
  const kb = statSync(gz).size / 1024;
  console.log(`${label}: ${kb.toFixed(2)} KB gz (budget ${maxKb} KB), br=${(statSync(br).size / 1024).toFixed(2)} KB`);
  if (kb > maxKb) process.exit(1);
}
