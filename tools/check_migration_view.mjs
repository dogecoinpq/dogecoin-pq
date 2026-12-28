// Exercise the exact schema script shipped in the offline page.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {test} from "node:test";
import {runInNewContext} from "node:vm";

const html = readFileSync(new URL("./migration-view.html",import.meta.url),"utf8");
const schema = html.split('<script id="schema">')[1].split("</script>")[0];
const parse = runInNewContext(schema + "\nparseStatus");
const read = o => parse(JSON.stringify(o));
const row = (state, lost = false, i = 0) =>
  ({batch_index:i,state,lost_confirmation:lost});
const report = (...batches) =>
  ({batches, all_confirmed:batches.every(b => b.state === "confirmed")});
const sample = report(row("confirmed"));
const journal = {count:1, head:"a".repeat(64), inspect_only:false, report:sample};

test("redacted CLI reports, inspection and external receipt modes", () => {
  for (const state of ["confirmed","mempool","conflict_or_missing","signed_unseen","untracked_review"]) {
    assert.equal(read(report(row(state))).rows[0].state,state);
  }
  for (const state of ["mempool","conflict_or_missing","reorg_review"]) {
    assert.equal(read(report(row(state,true))).rows[0].lost_confirmation,true);
  }
  assert.equal(read(journal).count,1);
  assert.equal(read({...journal,inspect_only:true}).inspected,true);
  assert.equal(read({...journal,anchored:true}).anchored,true);
  assert.ok(!("head" in read(journal)));
  const batch = Array.from({length:4096},(_,i)=>row("confirmed",false,i));
  assert.equal(read(report(...batch)).rows.length,4096);
  assert.throws(()=>read(report(...batch,row("confirmed",false,4096))));
});

test("reject contradictory states, unknown data, malformed and duplicate fields", () => {
  for (const bad of [
    null, [], {}, report(), {...sample,all_confirmed:false}, {...sample,inventory:{}},
    report(row("unknown")), report(row("confirmed",true)), report(row("signed_unseen",true)),
    report(row("reorg_review")), report(row("confirmed","false")), report(row("confirmed",false,1)),
    report({...row("mempool"),signed_hex:"excluded"}), report(row("confirmed"),row("confirmed")),
    {...journal,count:257}, {...journal,count:0}, {...journal,head:"x".repeat(64)},
    {...journal,anchored:true,inspect_only:true}, {...journal,anchored:"false"}
  ]) assert.throws(()=>read(bad));
  const raw = JSON.stringify(sample);
  for (const bad of [
    raw+raw, raw+" ".repeat(1024*1024), raw.replace(":0",":0.0"), raw.replace(":0",":-0"),
    raw.replace('"state":','"state":"mempool","state":'),
    raw.replace('"batches":','"batches":[],"batches":'),
    raw.replace('"confirmed"','"\\u0063onfirmed"')
  ]) assert.throws(()=>parse(bad));
});

test("the guide stops on missing evidence and stale observations", () => {
  const logic = html.split('<script id="decision">')[1].split("</script>")[0];
  const decide = runInNewContext(logic+"\ndecision");
  const snapshot = read({...journal,anchored:true});
  const confirmed = row("confirmed");
  const run = (r,seen) => decide(snapshot,r,"verified","both",seen);
  assert.equal(decide(snapshot,confirmed,"stop","both","confirmed"),"source");
  assert.equal(decide({...snapshot,inspected:true},confirmed,"verified","both","confirmed"),"source");
  assert.equal(decide(snapshot,confirmed,"verified","stop","confirmed"),"backup");
  assert.equal(run(confirmed,"unknown"),"sync");
  assert.equal(run(confirmed,"mempool"),"refresh");
  assert.equal(run(confirmed,"confirmed"),"confirmed");
  assert.equal(run(row("mempool"),"mempool"),"pending");
  assert.equal(run(row("mempool",true),"mempool"),"lost");
  assert.equal(run(row("reorg_review",true),"absent"),"lost");
  for (const state of ["conflict_or_missing","signed_unseen","untracked_review"]) {
    assert.equal(run(row(state),"absent"),"manual");
    assert.equal(run(row(state),"confirmed"),"refresh");
  }
});
