// The lines that are different, with small texts and with the largest ones.
import assert from 'node:assert/strict';
import { lines } from '../src/diff.js';

const said = (a, b) => lines(a, b).map(([which, line]) => which + line).join(' ');
assert.equal(said('a', 'a'), '');
assert.equal(said('a\nb\nc\nd', 'a\nc\nd\ne'), '-b +e');
assert.equal(said('a\nx\nb', 'a\ny\nb'), '-x +y');
assert.equal(said('b\na\nb', 'a\nb\na'), '-b +a');
assert.equal(said('', 'x'), '- +x');
// What is left of the first one and what is new, put together again, is the second one.
const random = (n) => Array.from({ length: n }, () => 'abc'[Math.floor(Math.random() * 3)]);
for (let i = 0; i < 500; i++) {
  const a = random(i % 12), b = random((i * 7) % 11), found = lines(a.join('\n'), b.join('\n'));
  const count = (list) => list.reduce((all, x) => ({ ...all, [x]: (all[x] ?? 0) + 1 }), { a: 0, b: 0, c: 0, '': 0 });
  const whole = (list) => (list.length ? list : ['']), before = count(whole(a)), after = count(whole(b));
  for (const [which, line] of found) before[line] += which === '-' ? -1 : 1;
  assert.deepEqual(before, after);
}
// Two policies of 16 KB with nothing in common do not stop the page.
const start = performance.now();
assert.equal(lines(`# a\n${'\n'.repeat(16000)}x`, `# b\n${'#\n'.repeat(8000)}y`).length, 24004);
assert.ok(performance.now() - start < 500);
// One side is empty, or is very long: nothing is compared, and it ends at once.
const blank = '\n'.repeat(400000), since = Date.now();
assert.equal(lines(`${blank}a`, 'a').length, 400000);
assert.equal(lines(`x${blank}a`, 'y\na').length, 400001);
// Few lines against many: the ones that both have are not shown.
assert.deepEqual(lines(`x${'\n'.repeat(10001)}same\nb`, 'y\nsame\nc').filter(([, line]) => line), [['-', 'x'], ['+', 'y'], ['-', 'b'], ['+', 'c']]);
assert(Date.now() - since < 2000);
