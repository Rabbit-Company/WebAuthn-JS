import fs from "fs/promises";
import { $ } from "bun";

await fs.rm("./module", { recursive: true, force: true });

const build = await Bun.build({
	entrypoints: ["./src/webauthn.ts", "./src/browser.ts"],
	outdir: "./module",
	target: "browser",
	format: "esm",
	naming: { entry: "[name].js" },
});
if (!build.success) throw new AggregateError(build.logs, "Build failed");

await $`tsc -p tsconfig.build.json`;
