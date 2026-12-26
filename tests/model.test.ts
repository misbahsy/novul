// Run with `bun test`.
import { expect, test } from "bun:test";
import { derive, headline } from "../src/lib/model";
import type { FindingView, Overview } from "../src/lib/types";

const finding = (id: number, over: Partial<FindingView>): FindingView => ({
  id, kind: "package", group_id: `CVE-${id}`, aliases: [], summary: "", priority: "critical", score: 9, kev: false, ecosystem: "npm",
  name: `pkg${id}`, installed_version: "1.0.0", fixed_version: "1.0.1", direct: true, dev: false, inferred: false,
  project_path: "/w/app/package-lock.json", project_name: "app", fix_command: "cd '/w/app' && npm install x", url: "", first_seen_at: 0,
  muted: false, epss: null, ...over,
});

test("a malicious package without a patched release or command is first in the Fix plan", () => {
  const mal = finding(1, { priority: "malicious", group_id: "MAL-1", score: null, fixed_version: null, fix_command: null });
  const { fixes } = derive([finding(2, {}), finding(3, { fixed_version: null, fix_command: null }), mal], false, false);
  expect(fixes.map((f) => [f.name, f.verb])).toEqual([["pkg1", "remove"], ["pkg2", "upgrade"], ["pkg3", "none"]]);
});

test("the headline doesn't say 'no known vulnerabilities' while estimated ones are hidden", () => {
  const h = headline(derive([finding(1, { inferred: true })], false, false), { last_check_at: 1, projects: 1, packages: 1 } as Overview);
  expect(h.title.flat().map((p) => p.t).join(" ")).toBe("Nothing urgent on this Mac");
  expect(h.sub).toEqual(["1 estimated issue hidden"]);
});
