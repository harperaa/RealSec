// Loaded with `node --import ./scripts/attacks/register.mjs` (see `npm run test:attacks`).
import { register } from "node:module";

register("./ts-hooks.mjs", import.meta.url);
