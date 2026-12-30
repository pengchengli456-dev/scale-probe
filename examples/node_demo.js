// Example 4: Node.js empirical Big-O profiling target.
// Try:
//   python skills/scale-probe/scripts/scale_probe.py profile examples/node_demo.js:dedupeSlow
//   python skills/scale-probe/scripts/scale_probe.py profile examples/node_demo.js:dedupeFast

function dedupeSlow(items) {
  const result = [];
  for (let i = 0; i < items.length; i++) {
    if (!result.includes(items[i])) {
      result.push(items[i]);
    }
  }
  return result;
}

function dedupeFast(items) {
  const seen = new Set();
  const result = [];
  for (let i = 0; i < items.length; i++) {
    const v = items[i];
    if (!seen.has(v)) {
      seen.add(v);
      result.push(v);
    }
  }
  return result;
}

module.exports = { dedupeSlow, dedupeFast };
