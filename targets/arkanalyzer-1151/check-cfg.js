#!/usr/bin/env node
// Summarize the CFG of one method from ArkAnalyzer's serialized ArkIR.
//
// The issue oracle is structural: a return inside a try that has a finally
// must reach the finally block before the method exit.  A return block that
// is neither after the finally nor able to reach it is a bypass.
const fs = require('fs');

const file = process.argv[2];
const wanted = process.argv[3] || 'foo';
const data = JSON.parse(fs.readFileSync(file, 'utf8'));

function findMethod(node) {
    if (!node || typeof node !== 'object') return null;
    if (Array.isArray(node)) {
        for (const item of node) {
            const found = findMethod(item);
            if (found) return found;
        }
        return null;
    }
    const sig = node.signature;
    if (sig && sig.name === wanted && node.body && node.body.cfg) return node;
    for (const key of Object.keys(node)) {
        const found = findMethod(node[key]);
        if (found) return found;
    }
    return null;
}

const method = findMethod(data);
if (!method) {
    console.log(`METHOD ${wanted} NOT_FOUND`);
    process.exit(0);
}

const blocks = method.body.cfg.blocks || [];
const byId = new Map(blocks.map(b => [b.id, b]));
const succ = new Map(blocks.map(b => [b.id, (b.successors || []).slice()]));
const pred = new Map(blocks.map(b => [b.id, (b.predecessors || []).slice()]));

function blockText(block) {
    return JSON.stringify(block.stmts || []);
}
function hasReturn(block) {
    return (block.stmts || []).some(
        s => s._ === 'ReturnStmt' || s._ === 'ReturnVoidStmt'
    );
}
function isFinally(block) {
    return blockText(block).includes('outer finally');
}
function forward(start) {
    const seen = new Set();
    const queue = [start];
    while (queue.length) {
        const id = queue.shift();
        if (seen.has(id)) continue;
        seen.add(id);
        for (const nxt of succ.get(id) || []) queue.push(nxt);
    }
    return seen;
}

const finallyBlocks = blocks.filter(isFinally).map(b => b.id);
const returnBlocks = blocks.filter(hasReturn).map(b => b.id);
const afterFinally = new Set();
for (const id of finallyBlocks) {
    for (const nxt of forward(id)) afterFinally.add(nxt);
}
const reachingFinally = returnBlocks.filter(id => {
    const reach = forward(id);
    return finallyBlocks.some(f => reach.has(f));
});
const bypassing = returnBlocks.filter(id => {
    if (finallyBlocks.includes(id)) return false;
    if (afterFinally.has(id)) return false;
    if (reachingFinally.includes(id)) return false;
    return true;
});

console.log(`METHOD ${wanted}`);
console.log(`BLOCKS ${blocks.length}`);
console.log(`FINALLY_BLOCKS ${JSON.stringify(finallyBlocks)}`);
console.log(`RETURN_BLOCKS ${JSON.stringify(returnBlocks)}`);
console.log(`RETURN_BLOCKS_REACHING_FINALLY ${JSON.stringify(reachingFinally)}`);
console.log(`RETURN_BLOCKS_AFTER_FINALLY ${JSON.stringify(
    returnBlocks.filter(id => afterFinally.has(id))
)}`);
console.log(`RETURN_BLOCKS_BYPASSING_FINALLY ${JSON.stringify(bypassing)}`);
console.log(`RETURN_BYPASSES_FINALLY=${bypassing.length > 0}`);
for (const id of returnBlocks) {
    const block = byId.get(id);
    console.log(
        `BLOCK ${id} pred=${JSON.stringify(pred.get(id) || [])} ` +
        `succ=${JSON.stringify(succ.get(id) || [])} ` +
        `stmts=${blockText(block).slice(0, 200)}`
    );
}
