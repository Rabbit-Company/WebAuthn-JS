import { cp, rm } from "node:fs/promises";
import { join } from "node:path";

const here = import.meta.dir;
const output = join(here, "dist");

await rm(output, { recursive: true, force: true });

const build = await Bun.build({
	entrypoints: [join(here, "app.ts")],
	outdir: output,
	target: "browser",
	format: "esm",
	minify: true,
	naming: "app.js",
});
if (!build.success) throw new AggregateError(build.logs, "Building the website failed");

for (const file of ["index.html", "style.css", "_headers"]) await cp(join(here, file), join(output, file));

console.log(`Website built in ${output}`);
