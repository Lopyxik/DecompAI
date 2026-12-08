// Run with: node --test tests/test_call_graph.js
const {test} = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const context = vm.createContext({});
vm.runInContext(fs.readFileSync(require('node:path').join(__dirname, '../decompai/web/call-graph.js'), 'utf8'), context);
const select = context.selectCallGraph;
const graph = {nodes: ['a','b','c','d','unrelated','api'].map(id => ({id,kind:id==='api'?'api':'context'})),
  edges: [['a','b'],['b','c'],['c','a'],['b','b'],['c','d'],['a','api'],['unrelated','api']].map(([source,target]) => ({source,target,sites:[10]}))};
test('depth, cycles, recursion, and shared APIs preserve real call relationships', () => {
  const view = select(graph, 'a', 1, true);
  assert.deepEqual(new Set(view.nodes.map(n => n.id)), new Set(['a','b','c','api']));
  assert.ok(view.edges.some(e => e.source === 'b' && e.target === 'b'));
  assert.ok(!select(graph,'a',6,true).nodes.some(n => n.id === 'unrelated'));
  assert.equal(select(graph,'a',2,true).nodes.length,5);
});
test('whole graph includes disconnected components and API filtering removes dangling edges', () => {
  assert.equal(select(graph,'a',2,true,true).nodes.length,6);
  const view = select(graph,'a',2,false,true);
  assert.equal(view.nodes.length,5);
  assert.ok(view.edges.every(e => e.source !== 'api' && e.target !== 'api'));
});
test('display cap is explicit and never leaves edges to hidden nodes', () => {
  const view = select(graph,'a',2,true,true,2);
  assert.equal(view.nodes.length,2);
  assert.equal(view.totalNodes,6);
  const ids = new Set(view.nodes.map(n => n.id));
  assert.ok(view.edges.every(e => ids.has(e.source) && ids.has(e.target)));
});
