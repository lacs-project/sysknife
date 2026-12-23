'use strict';

/**
 * Give every target a distinct name. Names the user typed are reserved first,
 * then each later duplicate takes the first of `<name>-2`, `<name>-3`, ... that
 * no target holds, so a generated name never collides with a typed one.
 */
function uniqueTargetNames(names) {
  const used = new Set(names);
  const seen = new Set();
  return names.map((name) => {
    if (!seen.has(name)) {
      seen.add(name);
      return name;
    }
    let n = 2;
    while (used.has(`${name}-${n}`)) n++;
    const unique = `${name}-${n}`;
    used.add(unique);
    seen.add(unique);
    return unique;
  });
}

module.exports = { uniqueTargetNames };
