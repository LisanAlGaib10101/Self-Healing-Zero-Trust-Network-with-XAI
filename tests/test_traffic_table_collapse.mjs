import assert from 'node:assert';
import { aggregateNotEvaluatedFlows } from '../frontend/src/utils/flowAggregation.js';

// Test 1: Single not-evaluated flow collapses into one summary row
const flows1 = [
  { timestamp: 1000.1, ipv4_src: '10.0.0.1', ipv4_dst: '10.0.0.2', ip_proto: 6, trust_state: 'NOT EVALUATED' }
];
const res1 = aggregateNotEvaluatedFlows(flows1);
assert.strictEqual(res1.length, 1);
assert.strictEqual(res1[0].summaryCount, 1);
assert.strictEqual(res1[0].trust_state, '1 flow not evaluated (TCP, 10.0.0.1 -> 10.0.0.2)');
assert.strictEqual(res1[0].ipv4_src, '10.0.0.1');
assert.strictEqual(res1[0].ipv4_dst, '10.0.0.2');
assert.strictEqual(res1[0].ip_proto, 6);
assert.strictEqual(res1[0].isSummary, true);
assert.strictEqual(res1[0].stateClass, 'na');

// Test 2: 300 flows in the same 5-second bucket collapse into exactly 1 summary row
const flows2 = [];
for (let i = 0; i < 300; i++) {
  flows2.push({
    timestamp: 1000.0 + (i * 0.01), // all within [1000.0, 1003.0], bucket 1000
    ipv4_src: '10.0.0.1',
    ipv4_dst: '10.0.0.2',
    ip_proto: 6,
    trust_state: 'NOT EVALUATED'
  });
}
const res2 = aggregateNotEvaluatedFlows(flows2);
assert.strictEqual(res2.length, 1, '300 flows in same 5s bucket should produce exactly 1 summary row');
assert.strictEqual(res2[0].summaryCount, 300);
assert.strictEqual(res2[0].trust_state, '300 flows not evaluated (TCP, 10.0.0.1 -> 10.0.0.2)');
assert.strictEqual(res2[0].timestamp, 1000.0 + (299 * 0.01));

// Test 3: Multiple 5-second buckets produce one summary row per bucket
const flows3 = [
  { timestamp: 1001.0, ipv4_src: '10.0.0.1', ipv4_dst: '10.0.0.2', ip_proto: 6 },
  { timestamp: 1003.0, ipv4_src: '10.0.0.1', ipv4_dst: '10.0.0.2', ip_proto: 6 },
  { timestamp: 1006.0, ipv4_src: '10.0.0.1', ipv4_dst: '10.0.0.2', ip_proto: 6 }, // bucket 1005
  { timestamp: 1012.0, ipv4_src: '10.0.0.1', ipv4_dst: '10.0.0.2', ip_proto: 6 }, // bucket 1010
];
const res3 = aggregateNotEvaluatedFlows(flows3);
assert.strictEqual(res3.length, 3, 'Should produce 3 buckets: 1000, 1005, 1010');
assert.strictEqual(res3[0].summaryCount, 2);
assert.strictEqual(res3[1].summaryCount, 1);
assert.strictEqual(res3[2].summaryCount, 1);

// Test 4: ICMP flows collapsed per bucket
const icmpFlows = [
  { timestamp: 1000.5, ipv4_src: '10.0.0.2', ipv4_dst: '10.0.0.1', ip_proto: 1, trust_state: 'NOT EVALUATED' },
  { timestamp: 1001.5, ipv4_src: '10.0.0.2', ipv4_dst: '10.0.0.1', ip_proto: 1, trust_state: 'NOT EVALUATED' },
];
const res4 = aggregateNotEvaluatedFlows(icmpFlows);
assert.strictEqual(res4.length, 1);
assert.strictEqual(res4[0].trust_state, '2 flows not evaluated (ICMP, 10.0.0.2 -> 10.0.0.1)');
assert.strictEqual(res4[0].ip_proto, 1);

// Test 5: Distinct protocols and endpoints are kept distinct
const mixedFlows = [
  { timestamp: 1000.1, ipv4_src: '10.0.0.1', ipv4_dst: '10.0.0.2', ip_proto: 6 }, // TCP
  { timestamp: 1000.2, ipv4_src: '10.0.0.1', ipv4_dst: '10.0.0.2', ip_proto: 17 }, // UDP
  { timestamp: 1000.3, ipv4_src: '10.0.0.2', ipv4_dst: '10.0.0.1', ip_proto: 1 }, // ICMP
];
const res5 = aggregateNotEvaluatedFlows(mixedFlows);
assert.strictEqual(res5.length, 3);
const protos = res5.map(r => r.ip_proto).sort((a, b) => a - b);
assert.deepStrictEqual(protos, [1, 6, 17]);

console.log('ALL FRONTEND AGGREGATION TESTS PASSED!');
