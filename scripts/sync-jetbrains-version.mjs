import fs from "node:fs";
import path from "node:path";

const root = process.cwd();
const pkgPath = path.join(root, "jetbrains-plugin", "package.json");
const propsPath = path.join(root, "jetbrains-plugin", "gradle.properties");

const { version } = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
if (!version) {
  throw new Error("jetbrains-plugin/package.json is missing a version.");
}

let props = fs.readFileSync(propsPath, "utf8");
if (/^pluginVersion=.*/m.test(props)) {
  props = props.replace(/^pluginVersion=.*/m, `pluginVersion=${version}`);
} else {
  props = `${props.trimEnd()}\npluginVersion=${version}\n`;
}
fs.writeFileSync(propsPath, props, "utf8");
console.log(`Synced jetbrains-plugin/gradle.properties -> pluginVersion=${version}`);
