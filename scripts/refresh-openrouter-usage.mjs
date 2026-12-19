import "../server/load-environment.ts";
import {refreshOpenRouterUsage} from "../server/openrouter-usage.ts";
console.log(JSON.stringify(await refreshOpenRouterUsage(process.cwd())));
