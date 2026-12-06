// SPDX-License-Identifier: Apache-2.0 OR MIT
// HTML helpers of the site build.

/**
 * @param {unknown} text
 * @returns {string}
 */
export function escapeHtml(text) {
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/**
 * The id attribute of an opening tag's attributes, or "".
 * @param {string | undefined} attrs
 * @returns {string}
 */
function idOf(attrs) {
  const id = /\sid="([^"]*)"/.exec(attrs ?? "");
  return id ? ` id="${id[1] ?? ""}"` : "";
}

/**
 * A table as indented bullets, for pages read in a narrow window: each row is a bullet led by
 * its first cell, the other cells nested under it, each labelled with its column's header.
 * Empty cells are left out; the ids of rows and cells stay on their bullets.
 * @param {string} table the HTML of one table
 * @returns {string}
 */
export function tableToBullets(table) {
  const cellsOf = (/** @type {string} */ row) =>
    [...row.matchAll(/<t[dh](\s[^>]*)?>([\s\S]*?)<\/t[dh]>/g)].map((m) => ({
      id: idOf(m[1]),
      html: (m[2] ?? "").trim(),
    }));
  const thead = /<thead>([\s\S]*?)<\/thead>/.exec(table);
  const heads = thead ? cellsOf(thead[1] ?? "").map((c) => c.html) : [];
  const body = thead ? table.replace(thead[0], "") : table;
  const items = [...body.matchAll(/<tr(\s[^>]*)?>([\s\S]*?)<\/tr>/g)].map((row) => {
    const cells = cellsOf(row[2] ?? "");
    const [first, ...rest] = cells;
    const id = idOf(row[1]) || (first?.id ?? "");
    const nested = rest
      .map((c, i) => ({ ...c, head: heads[i + 1] ?? "" }))
      .filter((c) => c.html)
      .map(
        (c) =>
          `<li${c.id}>${c.head ? `<span class="row-label">${c.head}:</span> ` : ""}${c.html}</li>`,
      );
    const sub = nested.length ? `\n<ul>\n${nested.join("\n")}\n</ul>` : "";
    return `<li${id}>${first?.html ?? ""}${sub}</li>`;
  });
  return `<ul class="rows">\n${items.join("\n")}\n</ul>`;
}
