/** The lines that only one of two texts has, in order, as [which, line]: '-' for the first one, '+' for the second one. */
export function lines(first, second) {
  const a = first.split('\n'), b = second.split('\n');
  let start = 0, end = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start++;
  while (end < a.length - start && end < b.length - start && a[a.length - 1 - end] === b[b.length - 1 - end]) end++;
  const x = a.slice(start, a.length - end), y = b.slice(start, b.length - end);
  // Too many lines to compare on a phone without stopping the page: all of them are shown.
  if (!x.length || !y.length || x.length * y.length > 1e6) return [...x.map((line) => ['-', line]), ...y.map((line) => ['+', line])];
  // The longest common part, from the end. One list with all the rows, because there may be many short ones.
  const wide = y.length + 1, longest = new Uint32Array((x.length + 1) * wide);
  for (let i = x.length - 1; i >= 0; i--) for (let j = y.length - 1; j >= 0; j--) longest[i * wide + j] = x[i] === y[j] ? longest[(i + 1) * wide + j + 1] + 1 : Math.max(longest[(i + 1) * wide + j], longest[i * wide + j + 1]);
  const found = [];
  let i = 0, j = 0;
  while (i < x.length || j < y.length) {
    if (i < x.length && j < y.length && x[i] === y[j]) { i++; j++; }
    else if (j >= y.length || (i < x.length && longest[(i + 1) * wide + j] >= longest[i * wide + j + 1])) found.push(['-', x[i++]]);
    else found.push(['+', y[j++]]);
  }
  return found;
}
