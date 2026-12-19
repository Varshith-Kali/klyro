// Static review preparation only. No deserialization, label adjudication or fresh-holdout claim.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {buildIndependentPositiveCorpus,buildLargeBenignCorpus,freezeIndependentManifest} from "../tests/validation/independent_corpus.ts";

const hash=bytes=>crypto.createHash("sha256").update(bytes).digest("hex");
const directory=path.resolve("evidence/runs",new Date().toISOString().replace(/[-:.]/g,"")+"-artifact-review");
fs.mkdirSync(directory,{recursive:true});
const corpus=[...buildIndependentPositiveCorpus(),...buildLargeBenignCorpus(500)];
const sources=corpus.map(item=>({review_id:hash(item.id+":"+hash(item.bytes)).slice(0,24),source_id:item.id,source_label:item.label,format:item.format,sha256:hash(item.bytes),bytes_hex:item.bytes.toString("hex")}));
const reviews=sources.map(item=>({review_id:item.review_id,content_sha256:item.sha256,format:item.format,reviewer_1:null,reviewer_1_label:null,reviewer_1_basis:null,reviewer_2:null,reviewer_2_label:null,reviewer_2_basis:null,adjudicated_label:null,adjudication_basis:null}));
const sourceFile=path.join(directory,"source.private.json"),reviewFile=path.join(directory,"reviews.private.jsonl");
fs.writeFileSync(sourceFile,JSON.stringify({scope:"GENERATED_FROZEN_CORPUS_AUDIT_NOT_REAL_MODEL_OR_UNSEEN_HOLDOUT",manifest_sha256:freezeIndependentManifest(corpus),samples:sources},null,2),{flag:"wx"});
fs.writeFileSync(reviewFile,reviews.map(row=>JSON.stringify(row)).join("\n")+"\n",{flag:"wx"});
const result={status:"AWAITING_TWO_INDEPENDENT_REVIEWERS",generated_at:new Date().toISOString(),samples:reviews.length,source_manifest_sha256:freezeIndependentManifest(corpus),review_template_sha256:hash(fs.readFileSync(reviewFile)),original_labels_changed:false,unseen_holdout_established:false,instructions:["Use static disassembly only; do not load or execute payloads","Assign two distinct independent reviewers; preserve their original labels and structural evidence","Separate serialization validity, malicious behavior and inconclusive status; malformed is not synonymous with malicious","Do not train/tune on an eventual independent holdout","No independence, agreement or accuracy is established by generating this template"]};
fs.writeFileSync(path.join(directory,"review-manifest.json"),JSON.stringify(result,null,2));
console.log(JSON.stringify({...result,directory}));
