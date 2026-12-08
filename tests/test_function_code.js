// Request lifecycle without a browser or a running Ghidra installation.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

function harness(fetch) {
  const slots = [];
  class Element {
    constructor(tag) { this.tag = tag; this.children = []; this.dataset = {}; }
    append(...children) { this.children.push(...children); }
    replaceChildren(...children) { this.children = children; }
    setAttribute() {}
  }
  const browse = new Element('button');
  const context = vm.createContext({fetch, document: {
    createElement: tag => new Element(tag), getElementById: () => browse,
    querySelectorAll: () => slots,
  }});
  const source = fs.readFileSync(path.join(__dirname, '../decompai/web/app.js'), 'utf8');
  vm.runInContext(source.slice(0, source.indexOf('byId("browse").onclick')), context);
  vm.runInContext(`report = {run_id: 'sample', ghidra: {functions: []}};
    selectedFile = {}; engine = {available: true}; showHeuristic = () => {};`, context);
  const mount = node => {
    const parent = new Element('div');
    context.mountFunctionRequest(parent, node);
    slots.push(...parent.children);
    return parent.children[0];
  };
  return {context, mount, browse, read: code => vm.runInContext(code, context)};
}

test('switching nodes during a request keeps code bound to its RVA and blocks duplicate requests', async () => {
  let resolve, calls = 0, sent;
  const h = harness((url, options) => {
    calls++; sent = {url, options};
    return new Promise(done => { resolve = done; });
  });
  assert.equal(h.mount({kind: 'api', rva: 8192}), undefined);
  const first = h.mount({rva: 4096});
  const pending = first.children[0].onclick();
  const second = h.mount({rva: 8192, exported: false});
  assert.equal(second.children[0].disabled, true);
  await h.context.decompileFunction(8192);
  assert.equal(calls, 1);
  assert.equal(sent.url, '/api/decompile');
  assert.equal(sent.options.headers['X-Function-RVA'], '0x1000');
  resolve({ok: true, json: async () => ({status: 'completed', functions: [{rva: 4096,
    assembly: [{rva: 4096, asm: 'RET'}], decompiled: 'void f(void) {}'}]})});
  await pending;
  assert.equal(h.read('report.ghidra.function_details[4096].functions[0].rva'), 4096);
  assert.equal(h.read('report.ghidra.function_details[8192]'), undefined);
  assert.equal(h.browse.disabled, false);
  assert.equal(first.children[0].hidden, true);
  assert.equal(second.children[0].disabled, false);
});

test('failed requests release controls and allow retry with partial ASM', async () => {
  let calls = 0;
  const h = harness(async () => ++calls === 1
    ? {ok: false, json: async () => ({error: 'Файл не совпадает'})}
    : {ok: true, json: async () => ({status: 'partial', reason: 'Лимит времени', limits: ['C недоступен'],
      functions: [{rva: 4096, assembly: [{rva: 4096, asm: 'RET'}], decompile_error: 'Timeout'}]})});
  const slot = h.mount({rva: 4096});
  await slot.children[0].onclick();
  assert.equal(h.read('busy'), false);
  assert.equal(slot.children[1].textContent, 'Файл не совпадает');
  await slot.children[0].onclick();
  assert.equal(calls, 2);
  assert.equal(slot.children[0].hidden, false);
  assert.equal(slot.children[0].disabled, false);
  assert.equal(slot.children[1].textContent, 'Лимит времени');
  assert.equal(h.read('report.ghidra.function_details[4096].functions[0].assembly[0].asm'), 'RET');
});
