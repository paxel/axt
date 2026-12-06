// SPDX-License-Identifier: Apache-2.0 OR MIT
// The picture of a type's bricks: each typed field of a description drawn as a flat brick in
// the colour of its kind of value, a composite as a plate that carries its own bricks, a list or
// a map as a stack of its item brick, and a time brick with the fields of its published record
// set into it. Static HTML; each brick links to the row that describes it.

import { escapeHtml } from "./html.js";

/** @typedef {Record<string, unknown>} JsonObject */
/** @typedef {{ name: string, type: string, optional: boolean }} Part */

/**
 * @param {string[]} names the bricks, without the namespace
 * @param {string} family
 * @returns {[string, string][]}
 */
const of = (names, family) => names.map((n) => [`axt.${n}`, family]);

/**
 * The kind of value of each brick, which gives it its colour.
 * @type {Map<string, string>}
 */
export const FAMILY = new Map([
  ...of(
    [
      "StringField",
      "MarkdownField",
      "EmailField",
      "PhoneField",
      "UrlField",
      "UriField",
      "ColourField",
      "IbanField",
      "BicField",
      "CountryField",
      "LanguageField",
      "CurrencyField",
      "MediaTypeField",
    ],
    "text",
  ),
  ...of(["IntField", "LongField", "DoubleField", "UcumField"], "number"),
  ...of(["DateField", "TimeField", "DateTimeField", "DurationField"], "time"),
  ...of(["EnumField", "BooleanField"], "choice"),
  ...of(["BytesField"], "bytes"),
  ...of(["ObjectField"], "composite"),
  ...of(["RelationField"], "relation"),
  ...of(["ExtensionField"], "extension"),
  ...of(["ListField", "MapField"], "container"),
]);

/** The published record whose fields make up the value of each time brick. */
export const TIME_RECORDS = new Map([
  ["axt.DateField", "axt.Date"],
  ["axt.TimeField", "axt.Time"],
  ["axt.DateTimeField", "axt.DateTime"],
  ["axt.DurationField", "axt.Duration"],
]);

/**
 * @param {unknown} value
 * @returns {value is JsonObject}
 */
function isObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function str(value) {
  return typeof value === "string" ? value : "";
}

/**
 * The parts of a record schema: its fields, each with its type and whether it may be null.
 * @param {unknown} schema
 * @returns {Part[]}
 */
export function recordParts(schema) {
  if (!isObject(schema) || !Array.isArray(schema.fields)) return [];
  return schema.fields.filter(isObject).map((f) => {
    const types = Array.isArray(f.type) ? f.type : [f.type];
    const shown = types
      .filter((t) => t !== "null")
      .map((t) => (typeof t === "string" ? t : "record"));
    return { name: str(f.name), type: shown.join(" or "), optional: types.includes("null") };
  });
}

/**
 * The parts of each time brick, read from the schemas of the published time records.
 * @param {(full: string) => unknown} schemaOf the schema of a published type, by full name
 * @returns {Map<string, Part[]>}
 */
export function timeParts(schemaOf) {
  /** @type {Map<string, Part[]>} */
  const out = new Map();
  for (const [brick, record] of TIME_RECORDS) {
    const parts = recordParts(schemaOf(record));
    if (parts.length) out.set(brick, parts);
  }
  return out;
}

/**
 * The brick of a typed field and the members it sets.
 * @param {unknown} field
 * @returns {{ name: string, value: JsonObject } | undefined}
 */
function brickOf(field) {
  if (!isObject(field) || !isObject(field.kind)) return undefined;
  const [entry] = Object.entries(field.kind);
  if (!entry || !isObject(entry[1])) return undefined;
  return { name: entry[0], value: entry[1] };
}

/**
 * One brick: a link with the field's emoji and label, its brick, and the parts of a time value.
 * @param {{ family: string, label: string, emoji: string, kind: string, href: string, title: string, optional: boolean, parts?: Part[] | undefined }} b
 * @returns {string}
 */
export function brick(b) {
  const classes = ["brick", `brick-${b.family}`];
  if (b.optional) classes.push("brick-optional");
  const emoji = b.emoji ? `<span aria-hidden="true">${escapeHtml(b.emoji)}</span> ` : "";
  let html =
    `<a class="${classes.join(" ")}" href="${escapeHtml(b.href)}" title="${escapeHtml(b.title)}">` +
    `<span class="brick-name">${emoji}${escapeHtml(b.label)}</span>` +
    `<span class="brick-kind">${escapeHtml(b.kind)}</span>`;
  if (b.parts?.length) {
    html += `<span class="brick-parts">${b.parts
      .map(
        (p) =>
          `<span${p.optional ? ' class="brick-part-optional"' : ""} title="${escapeHtml(
            `${p.name}: ${p.type}${p.optional ? ", may be left out" : ""}`,
          )}">${escapeHtml(p.name)}</span>`,
      )
      .join("")}</span>`;
  }
  return `${html}</a>`;
}

/**
 * The full name of a composite of a description: a nested one takes the namespace of the root
 * (spec/fields.md, section 9.1).
 * @param {string} name
 * @param {string} space
 * @returns {string}
 */
function composite(name, space) {
  return name.includes(".") || !space ? name : `${space}.${name}`;
}

/**
 * @typedef {object} PictureContext
 * @property {Map<string, Part[]>} parts the parts of each time brick
 * @property {(record: string, field: string) => string} rowHref the link to a field's row
 * @property {(record: string) => string} typeHref the link to a composite's section
 * @property {string} space the namespace of the root
 */

/**
 * A typed field drawn as bricks.
 * @param {JsonObject} field
 * @param {string} record the full name of the composite that holds the field, or "" for the root
 * @param {string[]} path the names from the root to the field
 * @param {PictureContext} ctx
 * @param {JsonObject} [as] the field whose label and row a list's item takes
 * @returns {string}
 */
function draw(field, record, path, ctx, as) {
  const b = brickOf(field);
  if (!b) return "";
  const shown = as ?? field;
  if (b.name === "axt.ListField" || b.name === "axt.MapField") {
    const inner = isObject(b.value[b.name === "axt.ListField" ? "items" : "values"])
      ? /** @type {JsonObject} */ (b.value[b.name === "axt.ListField" ? "items" : "values"])
      : {};
    const family = FAMILY.get(brickOf(inner)?.name ?? "") ?? "bytes";
    const count = b.name === "axt.ListField" ? "× n" : "key → n";
    return (
      `<div class="brick-stack brick-${family}">${draw(inner, record, path, ctx, shown)}` +
      `<span class="brick-count" title="${b.name === "axt.ListField" ? "a list" : "a map"}">${count}</span></div>`
    );
  }
  const texts = isObject(shown.texts) ? shown.texts : {};
  const name = str(shown.name);
  const own = b.name === "axt.ObjectField" ? composite(str(b.value.name), ctx.space) : "";
  const href = record ? ctx.rowHref(record, name) : ctx.typeHref(own);
  const kind = b.name.replace(/^axt\./, "") + (as ? " in a list" : "");
  const head = brick({
    family: FAMILY.get(b.name) ?? "bytes",
    label: str(texts.label) || name,
    emoji: str(texts.emoji),
    kind,
    href,
    title: `${path.join(" / ")}: ${str(shown.doc)}`,
    optional: shown.required !== true,
    parts: ctx.parts.get(b.name),
  });
  if (b.name !== "axt.ObjectField") return head;
  const fields = Array.isArray(b.value.fields) ? b.value.fields.filter(isObject) : [];
  return (
    `<div class="brick-plate">${head}<div class="brick-plate-bricks">` +
    fields.map((f) => draw(f, own, [...path, str(f.name)], ctx)).join("") +
    "</div></div>"
  );
}

/** The kinds of value in the order of the legend, each named as its class. */
const LEGEND = ["text", "number", "time", "choice", "bytes", "composite", "relation", "extension"];

/**
 * The legend of the colours and marks.
 * @returns {string}
 */
export function legendHtml() {
  return (
    '<p class="brick-legend">' +
    LEGEND.map((f) => `<span><i class="brick-${f}"></i>${f}</span>`).join("") +
    '<span><i class="brick-legend-optional"></i>optional</span><span>× n a list</span></p>'
  );
}

/**
 * The picture of a description: its root as a plate with all its bricks, and the legend.
 * @param {JsonObject} description
 * @param {Omit<PictureContext, "space">} ctx
 * @returns {string}
 */
export function brickPicture(description, ctx) {
  const root = brickOf(description);
  if (!root) return "";
  const full = str(root.value.name);
  const space = full.includes(".") ? full.slice(0, full.lastIndexOf(".")) : "";
  const label = str(isObject(description.texts) ? description.texts.label : "") || full;
  return (
    `<figure class="brick-picture" aria-label="${escapeHtml(`The bricks of ${label}`)}">` +
    `<div class="brick-bench">${draw(description, "", [str(description.name)], { ...ctx, space })}</div>` +
    `<figcaption>${legendHtml()}</figcaption></figure>\n`
  );
}

/**
 * The set of all bricks, one of each, each linked to its section, as on the Bricks page.
 * @param {string[]} names the full names of the bricks
 * @param {Map<string, Part[]>} parts
 * @returns {string}
 */
export function brickSet(names, parts) {
  const bricks = names.map((name) => {
    const one = brick({
      family: FAMILY.get(name) ?? "bytes",
      label: name.replace(/^axt\./, ""),
      emoji: "",
      kind: name,
      href: `#${name}`,
      title: name,
      optional: false,
      parts: parts.get(name),
    });
    return FAMILY.get(name) === "container"
      ? `<div class="brick-stack brick-container">${one}<span class="brick-count">${name === "axt.ListField" ? "× n" : "key → n"}</span></div>`
      : one;
  });
  return (
    '<figure class="brick-picture" aria-label="Every brick of AXT">' +
    `<div class="brick-bench brick-set">${bricks.join("")}</div>` +
    `<figcaption>${legendHtml()}</figcaption></figure>\n`
  );
}
