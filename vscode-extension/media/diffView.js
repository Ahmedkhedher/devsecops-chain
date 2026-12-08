(() => {
  "use strict";
  const MAX_LINES = 800;
  const MAX_CELLS = 250_000;

  function operations(before, after) {
    if (before.length * after.length > MAX_CELLS) {
      return [
        ...before.map((line) => ({ type: "delete", line })),
        ...after.map((line) => ({ type: "insert", line })),
      ];
    }
    const table = Array.from({ length: before.length + 1 }, () => new Uint16Array(after.length + 1));
    for (let i = before.length - 1; i >= 0; i -= 1) {
      for (let j = after.length - 1; j >= 0; j -= 1) {
        table[i][j] = before[i] === after[j] ? table[i + 1][j + 1] + 1 : Math.max(table[i + 1][j], table[i][j + 1]);
      }
    }
    const result = [];
    let i = 0;
    let j = 0;
    while (i < before.length && j < after.length) {
      if (before[i] === after[j]) { result.push({ type: "equal", line: before[i] }); i += 1; j += 1; }
      else if (table[i + 1][j] >= table[i][j + 1]) { result.push({ type: "delete", line: before[i++] }); }
      else { result.push({ type: "insert", line: after[j++] }); }
    }
    while (i < before.length) result.push({ type: "delete", line: before[i++] });
    while (j < after.length) result.push({ type: "insert", line: after[j++] });
    return result;
  }

  function rows(before, after) {
    const result = [];
    let oldNumber = 1;
    let newNumber = 1;
    let block = [];
    const flush = () => {
      const removed = block.filter((item) => item.type === "delete");
      const added = block.filter((item) => item.type === "insert");
      const length = Math.max(removed.length, added.length);
      for (let index = 0; index < length; index += 1) {
        const oldLine = removed[index];
        const newLine = added[index];
        result.push({
          kind: oldLine && newLine ? "change" : oldLine ? "delete" : "insert",
          oldNumber: oldLine ? oldNumber++ : null,
          newNumber: newLine ? newNumber++ : null,
          before: oldLine ? oldLine.line : "",
          after: newLine ? newLine.line : "",
        });
      }
      block = [];
    };
    for (const item of operations(before, after)) {
      if (item.type === "equal") {
        flush();
        result.push({ kind: "equal", oldNumber: oldNumber++, newNumber: newNumber++, before: item.line, after: item.line });
      } else block.push(item);
    }
    flush();
    return result;
  }

  function render(container, diffs) {
    container.replaceChildren();
    for (const diff of diffs || []) {
      const section = document.createElement("section");
      section.className = "diff-file";
      const heading = document.createElement("div");
      heading.className = "diff-file-heading";
      const name = document.createElement("strong");
      name.textContent = diff.manifest;
      const ecosystem = document.createElement("span");
      ecosystem.className = "muted small";
      ecosystem.textContent = diff.ecosystem;
      heading.append(name, ecosystem);
      const table = document.createElement("table");
      table.className = "diff-table";
      const thead = document.createElement("thead");
      const headRow = document.createElement("tr");
      for (const label of ["Before", "After"]) {
        const th = document.createElement("th");
        th.colSpan = 2;
        th.textContent = label;
        headRow.appendChild(th);
      }
      thead.appendChild(headRow);
      table.appendChild(thead);
      const tbody = document.createElement("tbody");
      const before = String(diff.before || "").split(/\r\n|\n|\r/);
      const after = String(diff.after || "").split(/\r\n|\n|\r/);
      if (before[before.length - 1] === "") before.pop();
      if (after[after.length - 1] === "") after.pop();
      const computed = rows(before, after);
      for (const row of computed.slice(0, MAX_LINES)) {
        const tr = document.createElement("tr");
        tr.className = `diff-row ${row.kind}`;
        for (const [number, content, side] of [[row.oldNumber, row.before, "before"], [row.newNumber, row.after, "after"]]) {
          const numberCell = document.createElement("td");
          numberCell.className = "diff-number";
          numberCell.textContent = number === null ? "" : number;
          const code = document.createElement("td");
          code.className = `diff-code ${side}`;
          code.textContent = content || (row.kind === "equal" ? "" : " ");
          tr.append(numberCell, code);
        }
        tbody.appendChild(tr);
      }
      table.appendChild(tbody);
      section.append(heading, table);
      if (computed.length > MAX_LINES) {
        const note = document.createElement("p");
        note.className = "notice";
        note.textContent = `Showing the first ${MAX_LINES} diff rows of ${computed.length}. The validated manifest remains the complete change.`;
        section.appendChild(note);
      }
      container.appendChild(section);
    }
  }

  window.DevSecOpsDiffView = { render };
})();
