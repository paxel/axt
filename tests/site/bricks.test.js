// SPDX-License-Identifier: Apache-2.0 OR MIT
// Tests for scripts/site/bricks.js: the picture of a description's bricks.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  FAMILY,
  brickPicture,
  brickSet,
  legendHtml,
  recordParts,
  timeParts,
} from "../../scripts/site/bricks.js";

/**
 * @param {string} name
 * @param {Record<string, unknown>} kind
 * @param {Record<string, unknown>} [common]
 */
const typed = (name, kind, common = {}) => ({
  name,
  doc: `The ${name}.`,
  texts: { label: name, help: "", emoji: "" },
  required: false,
  kind,
  ...common,
});

const DATE = {
  type: "record",
  name: "Date",
  namespace: "axt",
  fields: [
    { name: "year", type: ["null", "int"] },
    { name: "month", type: ["null", "int"] },
    { name: "day", type: "int" },
  ],
};

const CTX = {
  parts: timeParts((full) => (full === "axt.Date" ? DATE : undefined)),
  rowHref: (/** @type {string} */ record, /** @type {string} */ name) => `#${record}-${name}`,
  typeHref: (/** @type {string} */ full) => `#${full}`,
};

void test("bricks: every brick of axt.Field has a kind of value", () => {
  assert.equal(FAMILY.get("axt.StringField"), "text");
  assert.equal(FAMILY.get("axt.UcumField"), "number");
  assert.equal(FAMILY.get("axt.DurationField"), "time");
  assert.equal(FAMILY.get("axt.BooleanField"), "choice");
  assert.equal(FAMILY.get("axt.ObjectField"), "composite");
  assert.equal(FAMILY.get("axt.MapField"), "container");
});

void test("bricks: the parts of a record, with the ones that may be null", () => {
  assert.deepEqual(recordParts(DATE), [
    { name: "year", type: "int", optional: true },
    { name: "month", type: "int", optional: true },
    { name: "day", type: "int", optional: false },
  ]);
  assert.deepEqual(recordParts({ fields: [{ name: "x", type: ["null", { type: "record" }] }] }), [
    { name: "x", type: "record", optional: true },
  ]);
  assert.deepEqual(recordParts("string"), []);
  assert.deepEqual([...CTX.parts.keys()], ["axt.DateField"], "a missing record gives no parts");
});

void test("bricks: a description as a plate of bricks, linked to the rows", () => {
  const html = brickPicture(
    typed(
      "pet",
      {
        "axt.ObjectField": {
          name: "axt.example.v1.Pet",
          fields: [
            typed(
              "name",
              { "axt.StringField": {} },
              { required: true, texts: { label: "Name", emoji: "🏷️" } },
            ),
            typed("birthday", { "axt.DateField": {} }),
            typed("vets", {
              "axt.ListField": {
                items: typed("vets", {
                  "axt.ObjectField": {
                    name: "PetVet",
                    fields: [typed("phone", { "axt.PhoneField": {} })],
                  },
                }),
              },
            }),
            typed("scores", {
              "axt.MapField": { values: typed("scores", { "axt.IntField": {} }) },
            }),
            typed("odd", { "axt.ListField": {} }),
          ],
        },
      },
      { texts: { label: "Pet", emoji: "🐾" } },
    ),
    CTX,
  );
  assert.match(html, /^<figure class="brick-picture" aria-label="The bricks of Pet">/);
  assert.match(
    html,
    /<div class="brick-plate"><a class="brick brick-composite brick-optional" href="#axt\.example\.v1\.Pet" title="pet: The pet\."><span class="brick-name"><span aria-hidden="true">🐾<\/span> Pet<\/span><span class="brick-kind">ObjectField<\/span><\/a>/,
  );
  assert.match(
    html,
    /<a class="brick brick-text" href="#axt\.example\.v1\.Pet-name" title="pet \/ name: The name\.">/,
    "a required field has no dashed border",
  );
  assert.match(
    html,
    /<span class="brick-kind">DateField<\/span><span class="brick-parts"><span class="brick-part-optional" title="year: int, may be left out">year<\/span>.*<span title="day: int">day<\/span><\/span><\/a>/,
  );
  assert.match(
    html,
    /<div class="brick-stack brick-composite"><div class="brick-plate"><a class="brick brick-composite brick-optional" href="#axt\.example\.v1\.Pet-vets"[^>]*><span class="brick-name">vets<\/span><span class="brick-kind">ObjectField in a list<\/span><\/a><div class="brick-plate-bricks"><a class="brick brick-text brick-optional" href="#axt\.example\.v1\.PetVet-phone"/,
    "a list's composite takes the list's row, its fields the rows of its own section",
  );
  assert.match(html, /<span class="brick-count" title="a list">× n<\/span>/);
  assert.match(
    html,
    /<div class="brick-stack brick-number"><a class="brick brick-number brick-optional" href="#axt\.example\.v1\.Pet-scores"[^>]*>.*IntField in a list.*<span class="brick-count" title="a map">key → n<\/span>/,
  );
  assert.match(html, /<div class="brick-stack brick-bytes">/, "a list without items");
  assert.match(
    html,
    /<figcaption><p class="brick-legend"><span><i class="brick-text"><\/i>text<\/span>/,
  );
  assert.equal(brickPicture({ name: "x" }, CTX), "", "no brick, no picture");
  assert.equal(brickPicture({ name: "x", kind: { "axt.StringField": "no" } }, CTX), "");
});

void test("bricks: a field that is no typed field draws nothing", () => {
  const html = brickPicture(
    typed("top", { "axt.ObjectField": { name: "Top", fields: [{ name: "plain" }] } }),
    CTX,
  );
  assert.match(html, /href="#Top"/, "a root without namespace keeps its name");
  assert.match(html, /<div class="brick-plate-bricks"><\/div>/);
});

void test("bricks: the set of all bricks, each linked to its section", () => {
  const html = brickSet(
    ["axt.StringField", "axt.DateField", "axt.ListField", "axt.MapField", "axt.Odd"],
    CTX.parts,
  );
  assert.match(
    html,
    /<a class="brick brick-text" href="#axt\.StringField" title="axt\.StringField">/,
  );
  assert.match(
    html,
    /DateField<\/span><span class="brick-kind">axt\.DateField<\/span><span class="brick-parts">/,
  );
  assert.match(
    html,
    /<div class="brick-stack brick-container"><a class="brick brick-container" href="#axt\.ListField"[^>]*>.*?<\/a><span class="brick-count">× n<\/span><\/div>/,
  );
  assert.match(html, /href="#axt\.MapField".*?<span class="brick-count">key → n<\/span>/);
  assert.match(
    html,
    /<a class="brick brick-bytes" href="#axt\.Odd"/,
    "an unknown brick is drawn as bytes",
  );
  assert.match(legendHtml(), /<i class="brick-legend-optional"><\/i>optional/);
});
