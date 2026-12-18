import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

const browser = process.argv[2] || "chrome";
const pkgPath = path.resolve("browser-extension/package.json");
const ver = JSON.parse(fs.readFileSync(pkgPath, "utf8")).version;
const src = path.resolve("browser-extension/dist", browser);
const out = path.resolve("browser-extension", `secureflow-${browser}-v${ver}.zip`);

if (!fs.existsSync(src)) {
  console.error("Missing build output:", src);
  process.exit(1);
}

if (fs.existsSync(out) && fs.statSync(out).isFile()) {
  fs.unlinkSync(out);
}

if (process.platform === "win32") {
  execFileSync(
    "powershell.exe",
    [
      "-NoProfile",
      "-Command",
      `Compress-Archive -Path '${path.join(src, "*")}' -DestinationPath '${out}' -Force`,
    ],
    { stdio: "inherit" },
  );
} else {
  execFileSync("zip", ["-r", out, "."], { cwd: src, stdio: "inherit" });
}

console.log(`Wrote ${out}`);
