import { test } from "node:test";
import assert from "node:assert/strict";
import { BRAND, hasGithub } from "@/config/brand";

test("public repository link points at an owner/repo path on GitHub", () => {
  assert.equal(BRAND.github, "https://github.com/Payntum-xyz/payntum");
  assert.equal(hasGithub, true);
});
