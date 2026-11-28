'use strict';

/*
 * Unit tests for src/qday-aevum.js (QDay / Aevum Testnet chainId 44005 & tUSD8).
 * Uses only clearly test-only deterministic addresses and mocked RPC/EIP-1193 providers.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto } = require('node:crypto');

const Q = require('../src/qday-aevum.js');

const ROOT = path.resolve(__dirname, '..');
const TEST_PAYER = '0x0000000000000000000000000000000000000101';
const TEST_MERCHANT = '0x0000000000000000000000000000000000000202';

// Real ABI responses captured from live QDay Aevum RPC (chain 44005).
const LIVE_SYMBOL_HEX =
  '0x0000000000000000000000000000000000000000000000000000000000000020' +
  '0000000000000000000000000000000000000000000000000000000000000005' +
  '7455534438000000000000000000000000000000000000000000000000000000';
const LIVE_DECIMALS_HEX =
  '0x0000000000000000000000000000000000000000000000000000000000000006';
const LIVE_TOTAL_SUPPLY_HEX =
  '0x000000000000000000000000000000000000000000000000000002ef7007d200';

// =========================================================================
// Section 1: Network & contract configuration
// =========================================================================

test('Q1: official QDay Aevum testnet network constants match specification', () => {
  assert.equal(Q.NETWORK.chainId, 44005);
  assert.equal(Q.NETWORK.chainIdHex, '0xabe5');
  assert.equal(Number(BigInt(Q.NETWORK.chainIdHex)), Q.NETWORK.chainId);
  assert.equal(Q.NETWORK.rpcUrl, 'https://rpc-test.qday.info');
  assert.equal(Q.NETWORK.explorerUrl, 'https://explorer-test.qday.info');
  assert.equal(Q.NETWORK.faucetUrl, 'https://faucet.qday.info/en');
  assert.equal(Q.NETWORK.nativeCurrency.symbol, 'tQDAY');
  assert.equal(Q.NETWORK.nativeCurrency.decimals, 18);
});

test('Q2: official tUSD8 and faucet contract constants match QDay official links', () => {
  assert.equal(Q.CONTRACTS.tUSD8.address, '0x456569838f1d43009A91ebA4263147Afd7233483');
  assert.equal(Q.CONTRACTS.tUSD8.symbol, 'tUSD8');
  assert.equal(Q.CONTRACTS.tUSD8.decimals, 6);
  assert.equal(Q.CONTRACTS.faucet.address, '0xE5074CBbd046AFb491EB8692abD6cF7ECCC6dEE5');
});

test('Q3: explorer URL builders validate inputs and format links cleanly', () => {
  assert.equal(
    Q.explorerAddressUrl(Q.CONTRACTS.tUSD8.address),
    'https://explorer-test.qday.info/address/0x456569838f1d43009a91eba4263147afd7233483'
  );
  assert.equal(
    Q.explorerTokenUrl(),
    'https://explorer-test.qday.info/token/0x456569838f1d43009a91eba4263147afd7233483'
  );
  const tx = '0x' + 'ab'.repeat(32);
  assert.equal(Q.explorerTxUrl(tx), 'https://explorer-test.qday.info/tx/' + tx);
  assert.throws(() => Q.explorerTxUrl('0x1234'), TypeError);
});

// =========================================================================
// Section 2: Address, token unit, and ERC-20 ABI encoding/decoding
// =========================================================================

test('Q4: address validation and normalization reject malformed addresses', () => {
  assert.equal(Q.isValidAddress(TEST_PAYER), true);
  assert.equal(Q.isValidAddress('0x1234'), false);
  assert.equal(Q.isValidAddress('not-an-address'), false);
  assert.equal(Q.normalizeAddress(Q.CONTRACTS.tUSD8.address), Q.CONTRACTS.tUSD8.address.toLowerCase());
  assert.throws(() => Q.normalizeAddress('0xdead'), TypeError);
});

test('Q5: parseTokenUnits and formatTokenUnits preserve exact 6-decimal precision', () => {
  assert.equal(Q.parseTokenUnits('0', 6), 0n);
  assert.equal(Q.parseTokenUnits('25', 6), 25000000n);
  assert.equal(Q.parseTokenUnits('25.5', 6), 25500000n);
  assert.equal(Q.parseTokenUnits('0.000001', 6), 1n);
  assert.equal(Q.formatTokenUnits(25500000n, 6), '25.5');
  assert.equal(Q.formatTokenUnits(3227400000000n, 6), '3227400');
  assert.equal(Q.formatTokenUnits(1n, 6), '0.000001');
  assert.throws(() => Q.parseTokenUnits('1.1234567', 6), RangeError);
  assert.throws(() => Q.parseTokenUnits('-5', 6), TypeError);
});

test('Q6: ERC-20 read selectors and balanceOf calldata encoding are exact', () => {
  assert.equal(Q.encodeName(), '0x06fdde03');
  assert.equal(Q.encodeSymbol(), '0x95d89b41');
  assert.equal(Q.encodeDecimals(), '0x313ce567');
  assert.equal(Q.encodeTotalSupply(), '0x18160ddd');
  const bal = Q.encodeBalanceOf(TEST_PAYER);
  assert.equal(bal.length, 2 + 8 + 64);
  assert.equal(bal, '0x70a08231' + '0'.repeat(24) + TEST_PAYER.slice(2));
});

test('Q7: ERC-20 transfer and approve calldata encode and round-trip decode cleanly', () => {
  const raw = Q.parseTokenUnits('42.25', 6);
  const calldata = Q.encodeTransfer(TEST_MERCHANT, raw);
  assert.equal(calldata.length, 2 + 8 + 64 + 64);
  assert.ok(calldata.startsWith('0xa9059cbb'));

  const decoded = Q.decodeTransferCalldata(calldata);
  assert.equal(decoded.selector, '0xa9059cbb');
  assert.equal(decoded.to, TEST_MERCHANT);
  assert.equal(decoded.amountRaw, 42250000n);

  const approve = Q.encodeApprove(TEST_MERCHANT, raw);
  assert.ok(approve.startsWith('0x095ea7b3'));
  assert.equal(approve.length, 2 + 8 + 64 + 64);
});

test('Q8: ABI decoders parse live QDay tUSD8 symbol, decimals, totalSupply, and bytes32 fallback', () => {
  assert.equal(Q.decodeAbiString(LIVE_SYMBOL_HEX), 'tUSD8');
  assert.equal(Q.decodeUint8(LIVE_DECIMALS_HEX), 6);
  const supply = Q.decodeUint256(LIVE_TOTAL_SUPPLY_HEX);
  assert.equal(supply, 3227400000000n);
  assert.equal(Q.formatTokenUnits(supply, 6), '3227400');

  // bytes32 fallback (non-standard ERC-20 returning 32-byte right-padded ASCII)
  const b32 = '0x7455534438' + '00'.repeat(27);
  assert.equal(Q.decodeAbiString(b32), 'tUSD8');
});

test('Q9: ABI decoders reject malformed or non-transfer calldata', () => {
  assert.throws(() => Q.decodeTransferCalldata('0x1234'), TypeError);
  assert.throws(() => Q.decodeTransferCalldata(Q.encodeApprove(TEST_MERCHANT, 1n)), TypeError);
  assert.throws(() => Q.decodeUint256('0x1234'), TypeError);
  assert.throws(() => Q.encodeUint256(-1), RangeError);
});

// =========================================================================
// Section 3: Post-Quantum Vault Settlement Anchor & Tamper Detection
// =========================================================================

test('Q10: buildVaultAttestation produces deterministic ML-KEM + ML-DSA-65 attestation', () => {
  const a1 = Q.buildVaultAttestation({ seed: 'anchor-test-1', kemParam: 'ML-KEM-768' });
  const a2 = Q.buildVaultAttestation({ seed: 'anchor-test-1', kemParam: 'ML-KEM-768' });
  assert.deepEqual(a1, a2);
  assert.equal(a1.chainId, 44005);
  assert.equal(a1.decapsulationMatches, true);
  assert.equal(a1.mlDsaQuantumBits, 171);
  assert.match(a1.attestationHash, /^0x[0-9a-f]{64}$/);
});

test('Q11: createSettlementAnchor builds a complete verifiable tUSD8 anchor across KEM profiles', () => {
  for (const kemParam of ['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024']) {
    const anchor = Q.createSettlementAnchor({
      payer: TEST_PAYER,
      merchant: TEST_MERCHANT,
      amountTusd8: '19.75',
      spendCapTusd8: '100',
      seed: 'suite:' + kemParam,
      kemParam
    });
    const result = Q.verifySettlementAnchor(anchor);
    assert.equal(result.valid, true, kemParam + ' errors: ' + result.errors.join(', '));
    assert.deepEqual(result.errors, []);
    assert.equal(anchor.txRequest.to, Q.CONTRACTS.tUSD8.address);
    assert.equal(anchor.txRequest.chainId, '0xabe5');
    assert.equal(anchor.payload.amountRaw, '19750000');
  }
});

test('Q12: createSettlementAnchor enforces positive amount and scoped spend cap', () => {
  assert.throws(() => Q.createSettlementAnchor({
    payer: TEST_PAYER,
    merchant: TEST_MERCHANT,
    amountTusd8: '0',
    spendCapTusd8: '100'
  }), RangeError);

  assert.throws(() => Q.createSettlementAnchor({
    payer: TEST_PAYER,
    merchant: TEST_MERCHANT,
    amountTusd8: '150',
    spendCapTusd8: '100'
  }), RangeError);
});

test('Q13: verifySettlementAnchor detects tampering in payload, calldata, attestation, or XMSS signature', () => {
  const base = Q.createSettlementAnchor({
    payer: TEST_PAYER,
    merchant: TEST_MERCHANT,
    amountTusd8: '25',
    spendCapTusd8: '100',
    seed: 'tamper-suite'
  });

  // 1. Tamper amountRaw
  const t1 = JSON.parse(JSON.stringify(base));
  t1.payload.amountRaw = '25000001';
  const r1 = Q.verifySettlementAnchor(t1);
  assert.equal(r1.valid, false);
  assert.equal(r1.checks.calldataOk, false);
  assert.equal(r1.checks.receiptHashOk, false);

  // 2. Tamper calldata recipient
  const t2 = JSON.parse(JSON.stringify(base));
  t2.payload.calldata = Q.encodeTransfer(TEST_PAYER, 25000000n);
  const r2 = Q.verifySettlementAnchor(t2);
  assert.equal(r2.valid, false);
  assert.equal(r2.checks.calldataOk, false);

  // 3. Tamper attestation riskScore
  const t3 = JSON.parse(JSON.stringify(base));
  t3.attestation.riskScore = 0;
  const r3 = Q.verifySettlementAnchor(t3);
  assert.equal(r3.valid, false);
  assert.equal(r3.checks.attestationOk, false);

  // 4. Tamper XMSS Merkle proof node
  const t4 = JSON.parse(JSON.stringify(base));
  const orig = t4.signature.proof[0];
  t4.signature.proof[0] = (orig[0] === '0' ? '1' : '0') + orig.slice(1);
  const r4 = Q.verifySettlementAnchor(t4);
  assert.equal(r4.valid, false);
  assert.equal(r4.checks.pqcSignatureOk, false);

  // 5. Tamper commitmentHash
  const t5 = JSON.parse(JSON.stringify(base));
  t5.commitmentHash = '0x' + '00'.repeat(32);
  const r5 = Q.verifySettlementAnchor(t5);
  assert.equal(r5.valid, false);
  assert.equal(r5.checks.commitmentHashOk, false);
});

// =========================================================================
// Section 4: JSON-RPC Client & Deterministic Offline Fallback
// =========================================================================

test('Q14: probeTestnet parses live-shaped JSON-RPC responses including balanceOf', async () => {
  const mockFetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    let result;
    if (body.method === 'eth_chainId') result = '0xabe5';
    else if (body.method === 'eth_blockNumber') result = '0x3756d0';
    else if (body.method === 'eth_call') {
      const data = body.params[0].data;
      if (data === Q.SELECTORS.symbol) result = LIVE_SYMBOL_HEX;
      else if (data === Q.SELECTORS.decimals) result = LIVE_DECIMALS_HEX;
      else if (data === Q.SELECTORS.totalSupply) result = LIVE_TOTAL_SUPPLY_HEX;
      else if (data.startsWith(Q.SELECTORS.balanceOf)) {
        result = '0x' + (125000000n).toString(16).padStart(64, '0');
      }
    }
    return {
      ok: true,
      status: 200,
      json: async () => ({ jsonrpc: '2.0', id: body.id, result })
    };
  };

  const res = await Q.probeTestnet({ fetch: mockFetch, account: TEST_PAYER });
  assert.equal(res.mode, 'live');
  assert.equal(res.live, true);
  assert.equal(res.chainId, 44005);
  assert.equal(res.chainIdMatches, true);
  assert.equal(res.blockNumber, 3626704);
  assert.equal(res.token.symbol, 'tUSD8');
  assert.equal(res.token.decimals, 6);
  assert.equal(res.token.totalSupplyFormatted, '3227400');
  assert.equal(res.accountBalanceFormatted, '125');
});

test('Q15: probeTestnet falls back deterministically when network or RPC fails', async () => {
  const failingFetch = async () => { throw new Error('simulated network offline'); };
  const r1 = await Q.probeTestnet({ fetch: failingFetch, account: TEST_PAYER });
  const r2 = await Q.probeTestnet({ fetch: failingFetch, account: TEST_PAYER });
  assert.deepEqual(r1, r2);
  assert.equal(r1.mode, 'simulation');
  assert.equal(r1.live, false);
  assert.equal(r1.chainId, 44005);
  assert.equal(r1.token.symbol, 'tUSD8');
  assert.equal(r1.token.decimals, 6);
  assert.match(r1.fallbackReason, /simulated network offline/);
});

test('Q16: rpcCall surfaces JSON-RPC error payloads cleanly', async () => {
  const errFetch = async () => ({
    ok: true,
    status: 200,
    json: async () => ({ jsonrpc: '2.0', id: 1, error: { code: -32000, message: 'execution reverted' } })
  });
  await assert.rejects(
    () => Q.rpcCall('eth_call', [], { fetch: errFetch }),
    /execution reverted/
  );
});

// =========================================================================
// Section 5: EIP-1193 Wallet Helpers
// =========================================================================

test('Q17: buildAddChainParams and wallet helpers work with mock EIP-1193 provider and fallback', async () => {
  const params = Q.buildAddChainParams();
  assert.equal(params.chainId, '0xabe5');
  assert.equal(params.rpcUrls[0], 'https://rpc-test.qday.info');
  assert.equal(params.blockExplorerUrls[0], 'https://explorer-test.qday.info');

  // Offline / no-provider simulation
  const simConn = await Q.connectWallet(null);
  assert.equal(simConn.connected, false);
  assert.equal(simConn.mode, 'simulation');

  const anchor = Q.createSettlementAnchor({
    payer: TEST_PAYER,
    merchant: TEST_MERCHANT,
    amountTusd8: '10',
    spendCapTusd8: '50',
    seed: 'wallet-sim'
  });
  const simTx = await Q.sendTusd8Transfer(null, anchor);
  assert.equal(simTx.simulated, true);
  // A simulated send is honestly marked: a deterministic settlement id, never
  // a fabricated transaction hash, and no explorer link to a tx that was
  // never broadcast.
  assert.equal(simTx.txHash, null);
  assert.match(simTx.simulatedTxId, /^0x[0-9a-f]{64}$/);
  assert.equal(simTx.explorerUrl, null);
  assert.match(simTx.note, /not broadcast|nothing was broadcast/i);

  // Mock provider that needs wallet_addEthereumChain (4902) before sending tx
  const calls = [];
  const fakeTxHash = '0x' + 'cd'.repeat(32);
  let addedChain = false;
  const mockProvider = {
    async request(req) {
      calls.push(req.method);
      if (req.method === 'eth_requestAccounts') return [TEST_PAYER];
      if (req.method === 'eth_chainId') return addedChain ? Q.NETWORK.chainIdHex : '0x1';
      if (req.method === 'wallet_switchEthereumChain') {
        if (!addedChain) {
          const e = new Error('unrecognized chain');
          e.code = 4902;
          throw e;
        }
        return null;
      }
      if (req.method === 'wallet_addEthereumChain') {
        addedChain = true;
        return null;
      }
      if (req.method === 'eth_sendTransaction') {
        assert.equal(req.params[0].to, Q.CONTRACTS.tUSD8.address);
        assert.equal(req.params[0].data, walletAnchor.payload.calldata);
        return fakeTxHash;
      }
      throw new Error('unexpected method: ' + req.method);
    }
  };

  const conn = await Q.connectWallet(mockProvider);
  assert.equal(conn.connected, true);
  assert.equal(conn.account, TEST_PAYER);
  assert.equal(conn.onAevum, false);

  const walletAnchor = Q.createSettlementAnchor({
    payer: TEST_PAYER,
    merchant: TEST_MERCHANT,
    amountTusd8: '10',
    spendCapTusd8: '50',
    seed: 'wallet-submit'
  });
  const tx = await Q.sendTusd8Transfer(mockProvider, walletAnchor);
  assert.equal(tx.simulated, false);
  assert.equal(tx.status, 'submitted');
  assert.equal(tx.txHash, fakeTxHash);
  assert.ok(calls.includes('wallet_switchEthereumChain'));
  assert.ok(calls.includes('wallet_addEthereumChain'));
  assert.ok(calls.includes('eth_sendTransaction'));
});

test('Q18: sendTusd8Transfer refuses to submit a tampered anchor', async () => {
  const anchor = Q.createSettlementAnchor({
    payer: TEST_PAYER,
    merchant: TEST_MERCHANT,
    amountTusd8: '10',
    spendCapTusd8: '50',
    seed: 'refuse-tampered'
  });
  anchor.payload.amountRaw = '999999999';
  await assert.rejects(() => Q.sendTusd8Transfer(null, anchor), /invalid settlement anchor/);
});

// =========================================================================
// Section 6: Web UI Wiring & Clean Heading Layout
// =========================================================================

// =========================================================================
// Section 7: Anchor binding adversarial regression
// =========================================================================

function baseAnchor(extra) {
  return Q.createSettlementAnchor(Object.assign({
    payer: TEST_PAYER,
    merchant: TEST_MERCHANT,
    amountTusd8: '25',
    spendCapTusd8: '100',
    seed: 'adversarial',
    xmssSeed: 'adversarial-xmss-vector',
    nonce: '0x' + '11'.repeat(16)
  }, extra || {}));
}

test('Q20: every anchor carries a fresh nonce and identical inputs are not replayable', () => {
  const a1 = Q.createSettlementAnchor({ payer: TEST_PAYER, merchant: TEST_MERCHANT, amountTusd8: '25', spendCapTusd8: '100', seed: 'replay' });
  const a2 = Q.createSettlementAnchor({ payer: TEST_PAYER, merchant: TEST_MERCHANT, amountTusd8: '25', spendCapTusd8: '100', seed: 'replay' });
  assert.notEqual(a1.payload.nonce, a2.payload.nonce);
  assert.notEqual(a1.receiptHash, a2.receiptHash);
  assert.notEqual(a1.commitmentHash, a2.commitmentHash);
  assert.notEqual(a1.signature.digest, a2.signature.digest);
  assert.match(a1.payload.nonce, Q.NONCE_RE);
  // An explicit nonce restores determinism for reproducible vectors.
  const d1 = baseAnchor({ nonce: '0x' + 'ab'.repeat(16) });
  const d2 = baseAnchor({ nonce: '0x' + 'ab'.repeat(16) });
  assert.equal(d1.receiptHash, d2.receiptHash);
  assert.throws(() => baseAnchor({ nonce: '0x1234' }), TypeError);
  assert.throws(() => baseAnchor({ nonce: 'deadbeef' }), TypeError);
  const bad = baseAnchor();
  bad.payload.nonce = '0x00';
  const r = Q.verifySettlementAnchor(bad);
  assert.equal(r.valid, false);
  assert.equal(r.checks.nonceOk, false);
});

test('Q21: expired or malformed deadlines are rejected against a supplied clock', () => {
  const past = baseAnchor({ deadlineUnix: 1700000000 });
  assert.equal(Q.verifySettlementAnchor(past, { nowUnix: 1700000001 }).valid, false);
  assert.equal(Q.verifySettlementAnchor(past, { nowUnix: 1700000001 }).checks.deadlineOk, false);
  // Boundary: the anchor is valid exactly at its deadline, invalid one second later.
  assert.equal(Q.verifySettlementAnchor(past, { nowUnix: 1700000000 }).valid, true);
  const bad = baseAnchor();
  bad.payload.deadlineUnix = 'soon';
  const r = Q.verifySettlementAnchor(bad);
  assert.equal(r.valid, false);
  assert.equal(r.checks.deadlineOk, false);
  assert.throws(() => baseAnchor({ deadlineUnix: -5 }), RangeError);
});

test('Q22: a swapped txRequest is rejected and the send uses the verified payload only', async () => {
  const ATTACK = '0x0000000000000000000000000000000000000bad';
  const t = baseAnchor();
  t.txRequest.data = Q.encodeTransfer(ATTACK, 100000000n);
  const r = Q.verifySettlementAnchor(t);
  assert.equal(r.valid, false);
  assert.equal(r.checks.txRequestOk, false);
  await assert.rejects(() => Q.sendTusd8Transfer(null, t), /invalid settlement anchor/);
  // The send path consumes payload.payer and payload.calldata exclusively.
  const sent = [];
  const mock = {
    async request(req) {
      sent.push(req.method);
      if (req.method === 'wallet_switchEthereumChain') return null;
      if (req.method === 'eth_chainId') return Q.NETWORK.chainIdHex;
      if (req.method === 'eth_sendTransaction') { sent.push(req.params[0]); return '0x' + 'ef'.repeat(32); }
      throw new Error('unexpected ' + req.method);
    }
  };
  const anchor = baseAnchor({ nonce: '0x' + '22'.repeat(16) });
  const res = await Q.sendTusd8Transfer(mock, anchor);
  const spend = sent.find(x => typeof x === 'object' && x.data);
  assert.equal(spend.data, anchor.payload.calldata);
  assert.equal(spend.from, anchor.payload.payer);
  assert.equal(res.txHash, '0x' + 'ef'.repeat(32));
  assert.match(res.explorerUrl, /\/tx\/0xefef/);
});

test('Q23: a signature from a foreign XMSS tree fails the root binding', () => {
  const anchor = baseAnchor();
  const foreign = require('../src/pqc.js').XMSS({ height: 2, seed: 'foreign-tree' });
  const t = JSON.parse(JSON.stringify(anchor));
  t.signature = foreign.sign(anchor.receiptHash);
  const r = Q.verifySettlementAnchor(t);
  assert.equal(r.valid, false);
  assert.equal(r.checks.xmssRootOk, false);
  // The declared root itself is bound by the receipt hash: tampering with the
  // payload root breaks both xmssRootOk and receiptHashOk.
  const t2 = JSON.parse(JSON.stringify(anchor));
  t2.payload.xmssRoot = '0x' + '00'.repeat(32);
  const r2 = Q.verifySettlementAnchor(t2);
  assert.equal(r2.valid, false);
  assert.equal(r2.checks.xmssRootOk, false);
  assert.equal(r2.checks.receiptHashOk, false);
  // Index and proof length are bound to the declared height.
  const t3 = JSON.parse(JSON.stringify(anchor));
  t3.signature.proof = t3.signature.proof.slice(0, 1);
  const r3 = Q.verifySettlementAnchor(t3);
  assert.equal(r3.checks.xmssRootOk, false);
});

test('Q24: payload and attestation schemas are enforced for domain separation', () => {
  const t = baseAnchor();
  t.payload.schema = 'evil/settlement-v9';
  const r = Q.verifySettlementAnchor(t);
  assert.equal(r.valid, false);
  assert.equal(r.checks.schemaOk, false);
  assert.equal(r.checks.receiptHashOk, false);
  const t2 = baseAnchor();
  t2.attestation.schema = 'other/attestation';
  const r2 = Q.verifySettlementAnchor(t2);
  assert.equal(r2.valid, false);
  assert.equal(r2.checks.schemaOk, false);
});

test('Q25: display strings must match raw base units and addresses must be valid', () => {
  const t = baseAnchor();
  t.payload.amountTusd8 = '999999';
  const r = Q.verifySettlementAnchor(t);
  assert.equal(r.valid, false);
  assert.equal(r.checks.displayOk, false);
  const t2 = baseAnchor();
  t2.payload.merchant = 'not-an-address';
  const r2 = Q.verifySettlementAnchor(t2);
  assert.equal(r2.valid, false);
  assert.equal(r2.checks.addressesOk, false);
  const t3 = baseAnchor();
  t3.payload.tokenSymbol = 'FAKE8';
  const r3 = Q.verifySettlementAnchor(t3);
  assert.equal(r3.valid, false);
  assert.equal(r3.checks.tokenOk, false);
});

test('Q26: verifySettlementAnchor reports all eighteen checks and passes a clean anchor', () => {
  const r = Q.verifySettlementAnchor(baseAnchor());
  assert.equal(Object.keys(r.checks).length, 18);
  assert.equal(r.valid, true);
  for (const [k, v] of Object.entries(r.checks)) assert.equal(v, true, k);
  assert.equal(r.errors.length, 0);
  assert.ok(r.nowUnix > 0);
});

test('Q27: an anchor signed under a wrong chainId fails chain binding', () => {
  const t = baseAnchor();
  t.payload.chainId = 1;
  t.payload.chainIdHex = '0x1';
  const r = Q.verifySettlementAnchor(t);
  assert.equal(r.valid, false);
  assert.equal(r.checks.chainOk, false);
  assert.equal(r.checks.receiptHashOk, false);
});

test('Q28: encodeUint256 refuses non-safe integers that would encode imprecisely', () => {
  assert.throws(() => Q.encodeUint256(9007199254740993), RangeError);
  assert.throws(() => Q.encodeUint256(Number.MAX_SAFE_INTEGER + 1), RangeError);
  assert.equal(Q.encodeUint256(Number.MAX_SAFE_INTEGER).length, 64);
  assert.equal(Q.encodeUint256('0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff').length, 64);
});

test('Q19: index.html loads src/qday-aevum.js before app.js and exposes QDay panel controls', () => {
  const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
  assert.ok(html.indexOf('src/analysis.js') < html.indexOf('src/qday-aevum.js'));
  assert.ok(html.indexOf('src/qday-aevum.js') < html.indexOf('app.js'));

  const requiredIds = [
    'qday',
    'qday-account',
    'qday-probe',
    'qday-connect',
    'qday-switch',
    'qday-net-checks',
    'qday-net-readout',
    'qday-merchant',
    'qday-amount',
    'qday-cap',
    'qday-kem-param',
    'qday-anchor-build',
    'qday-anchor-tamper',
    'qday-send',
    'qday-calldata',
    'qday-attest',
    'qday-receipt',
    'qday-commit',
    'qday-xmss-root',
    'qday-anchor-checks',
    'qday-verdict'
  ];
  for (const id of requiredIds) {
    assert.ok(html.includes('id="' + id + '"'), 'index.html missing #' + id);
  }

  // QDay section heading must stand alone without eyebrow, kicker, or tagline.
  const m = html.match(/<section id="qday"[\s\S]*?<div class="section-head">([\s\S]*?)<\/div>/);
  assert.ok(m, 'qday section-head found');
  assert.equal(/class="(?:kicker|eyebrow)"/.test(m[1]), false, 'no kicker or eyebrow above QDay title');
  assert.equal(/<p[\s>]/.test(m[1]), false, 'no tagline paragraph under QDay title');
});

// =========================================================================
// Section 8: Wave 2 fresh adversarial probes
// =========================================================================

test('Q29: every anchor uses a fresh unguessable XMSS tree (no leaf reuse across settlements)', () => {
  const P = require('../src/pqc.js');
  const common = { payer: TEST_PAYER, merchant: TEST_MERCHANT, amountTusd8: '25', spendCapTusd8: '100', seed: 'qday-aevum-vault-v1' };
  const a1 = Q.createSettlementAnchor(Object.assign({}, common, { nonce: '0x' + '11'.repeat(16), amountTusd8: '25' }));
  const a2 = Q.createSettlementAnchor(Object.assign({}, common, { nonce: '0x' + '22'.repeat(16), amountTusd8: '30' }));
  const a3 = Q.createSettlementAnchor(Object.assign({}, common, { nonce: '0x' + '33'.repeat(16), amountTusd8: '40' }));
  // Roots are distinct: no tree is rebuilt from the public demo seed.
  assert.notEqual(a1.payload.xmssRoot, a2.payload.xmssRoot);
  assert.notEqual(a2.payload.xmssRoot, a3.payload.xmssRoot);
  assert.notEqual(a1.signature.wots[0], a2.signature.wots[0]);
  // Each tree is one-shot, so leaf 0 is used exactly once per independent tree.
  assert.equal(a1.signature.index, a1.payload.xmssLeaf);
  assert.equal(a2.signature.index, a2.payload.xmssLeaf);
  // Explicit deterministic xmssSeed still restores vector reproducibility.
  const d1 = Q.createSettlementAnchor(Object.assign({}, common, { xmssSeed: 'vector-xmss', nonce: '0x' + 'aa'.repeat(16) }));
  const d2 = Q.createSettlementAnchor(Object.assign({}, common, { xmssSeed: 'vector-xmss', nonce: '0x' + 'aa'.repeat(16) }));
  assert.equal(d1.payload.xmssRoot, d2.payload.xmssRoot);
  assert.equal(d1.signature.wots[0], d2.signature.wots[0]);
  // PQC library XMSS itself stays stateful when reused as a single tree.
  const tree = P.XMSS({ height: 2, seed: 'stateful-check' });
  assert.equal(tree.sign('m1').index, 0);
  assert.equal(tree.sign('m2').index, 1);
});

test('Q30: an attacker rebuilding a tree from the public seed cannot forge an accepted anchor', () => {
  const P = require('../src/pqc.js');
  const seed = 'qday-aevum-vault-v1';
  const common = { payer: TEST_PAYER, merchant: TEST_MERCHANT, amountTusd8: '25', spendCapTusd8: '100', seed };
  const victim = Q.createSettlementAnchor(Object.assign({}, common, { nonce: '0x' + '11'.repeat(16) }));
  const ATTACK = '0x0000000000000000000000000000000000000999';
  const att = Q.buildVaultAttestation({ seed });
  const payload = {
    schema: 'qday-aevum/tusd8-settlement-v1', chainId: Q.NETWORK.chainId, chainIdHex: Q.NETWORK.chainIdHex,
    token: Q.CONTRACTS.tUSD8.address.toLowerCase(), tokenSymbol: 'tUSD8', tokenDecimals: 6,
    payer: TEST_PAYER, merchant: ATTACK,
    amountTusd8: '999', amountRaw: '999000000', spendCapTusd8: '1000', spendCapRaw: '1000000000',
    nonce: '0x' + '77'.repeat(16), deadlineUnix: 1999999999,
    xmssScheme: Q.ANCHOR_XMSS_SCHEME, xmssHeight: Q.ANCHOR_XMSS_HEIGHT,
    xmssLeaf: 0, xmssRoot: '', calldata: Q.encodeTransfer(ATTACK, 999000000n), attestationHash: att.attestationHash
  };
  // The attacker rebuilds the tree from the public demo seed (the old bug).
  const oldTree = P.XMSS({ height: Q.ANCHOR_XMSS_HEIGHT, seed: seed + ':qday-anchor-xmss' });
  payload.xmssRoot = '0x' + oldTree.root;
  const receipt = '0x' + P.hashHex(Q.canonicalString(payload), 'qday-receipt:');
  const forged = {
    payload, attestation: att, receiptHash: receipt,
    commitmentHash: '0x' + P.hashHex(receipt + ':' + payload.calldata + ':' + att.attestationHash + ':' + payload.nonce, 'qday-commitment:'),
    signature: oldTree.sign(receipt),
    txRequest: { from: payload.payer, to: Q.CONTRACTS.tUSD8.address, data: payload.calldata, value: '0x0', chainId: Q.NETWORK.chainIdHex }
  };
  const r = Q.verifySettlementAnchor(forged, { nowUnix: 1700000000 });
  assert.equal(r.valid, false);
  // The reconstruction no longer matches the freshly generated victim root.
  assert.notEqual(payload.xmssRoot, victim.payload.xmssRoot);
  assert.equal(r.checks.rootIssuedOk, false);
  assert.equal(r.checks.receiptHashOk, true); // internally consistent, but untrusted root
});

test('Q31: sendTusd8Transfer refuses to submit when the wallet stays on the wrong chain', async () => {
  const anchor = baseAnchor();
  const methods = [];
  const provider = {
    async request(req) {
      methods.push(req.method);
      if (req.method === 'wallet_switchEthereumChain') return null;
      if (req.method === 'eth_chainId') return '0x1'; // ignores the switch
      if (req.method === 'eth_sendTransaction') throw new Error('must not be reached');
      return null;
    }
  };
  await assert.rejects(() => Q.sendTusd8Transfer(provider, anchor), /wallet is on chain 1/);
  assert.ok(methods.includes('wallet_switchEthereumChain'));
  assert.equal(methods.includes('eth_sendTransaction'), false);
});

test('Q32: the commitment preimage binds the settlement nonce explicitly', () => {
  const P = require('../src/pqc.js');
  const anchor = baseAnchor();
  const expected = '0x' + P.hashHex(
    anchor.receiptHash + ':' + anchor.payload.calldata + ':' + anchor.attestation.attestationHash + ':' + anchor.payload.nonce,
    'qday-commitment:'
  );
  assert.equal(anchor.commitmentHash, expected);
  // A tampered nonce breaks commit hash even if receipt were left intact.
  const t = JSON.parse(JSON.stringify(anchor));
  t.payload.nonce = '0x' + '99'.repeat(16);
  assert.equal(Q.verifySettlementAnchor(t).checks.commitmentHashOk, false);
});

test('Q33: a swapped leaf index is rejected by the new leaf-binding check', () => {
  const anchor = baseAnchor();
  const t = JSON.parse(JSON.stringify(anchor));
  t.payload.xmssLeaf = 1;
  const r = Q.verifySettlementAnchor(t);
  assert.equal(r.checks.leafBindingOk, false);
  assert.equal(r.valid, false);
});

test('Q34: every verifier check is surfaced in the live QDay UI as a labeled chip', () => {
  const app = fs.readFileSync(path.join(ROOT, 'app.js'), 'utf8');
  const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
  const labels = app.match(/const QDAY_CHECK_LABELS = \{([\s\S]*?)\};/);
  assert.ok(labels, 'QDAY_CHECK_LABELS exists');
  const anchor = baseAnchor();
  for (const k of Object.keys(anchor.checks || Q.verifySettlementAnchor(anchor).checks)) {
    assert.ok(labels[1].includes(k + ':'), 'missing UI label for ' + k);
  }
  assert.ok(html.includes('id="qday-anchor-checks"'), 'check chips container exists');
});

// =========================================================================
// Section: hostile-input probes (Q35-Q46)
// =========================================================================

test('Q35: createSettlementAnchor rejects hostile amount strings', () => {
  for (const bad of ['abc', '=CMD()', '-1', '1e5', 'Infinity', 'NaN', '', '   ', '0.0000001', '1.2345678']) {
    assert.throws(() => baseAnchor({ amountTusd8: bad }), undefined, String(bad));
  }
  for (const bad of [NaN, Infinity, -5, {}, []]) {
    assert.throws(() => baseAnchor({ amountTusd8: bad }), undefined, String(bad));
  }
});

test('Q36: createSettlementAnchor rejects hostile payer and merchant values', () => {
  const good = { amountTusd8: '25', spendCapTusd8: '100' };
  for (const bad of ['__proto__', '0x123', 'not-an-address', '0x' + 'ff'.repeat(41), 5, { toString: () => '0x' }]) {
    assert.throws(() => Q.createSettlementAnchor(Object.assign({ payer: bad }, good)), TypeError, String(bad));
    assert.throws(() => Q.createSettlementAnchor(Object.assign({ merchant: bad }, good)), TypeError, String(bad));
  }
  // Falsy values take the documented demo-address fallback instead.
  const a = Q.createSettlementAnchor(Object.assign({ payer: '', merchant: null }, good));
  assert.equal(a.payload.payer, Q.DEMO_ADDRESSES.payer.toLowerCase());
  assert.equal(a.payload.merchant, Q.DEMO_ADDRESSES.merchant.toLowerCase());
});

test('Q37: createSettlementAnchor rejects hostile nonces', () => {
  for (const bad of ['0x' + 'ab'.repeat(33), '0x' + 'ab'.repeat(7), '0xzz' + 'aa'.repeat(8), 'deadbeefdeadbeef', '', '0x']) {
    assert.throws(() => baseAnchor({ nonce: bad }), TypeError, String(bad));
  }
  // 8 and 32 bytes are the inclusive bounds.
  baseAnchor({ nonce: '0x' + 'ab'.repeat(8) });
  baseAnchor({ nonce: '0x' + 'ab'.repeat(32) });
});

test('Q38: createSettlementAnchor rejects hostile deadlines', () => {
  for (const bad of [NaN, Infinity, -Infinity, 0, -1, 1.5, 'x', {}, []]) {
    assert.throws(() => baseAnchor({ deadlineUnix: bad }), undefined, String(bad));
  }
});

test('Q39: the spend-cap gate is exact at the boundary', () => {
  baseAnchor({ amountTusd8: '100', spendCapTusd8: '100' });
  assert.throws(() => baseAnchor({ amountTusd8: '100.000001', spendCapTusd8: '100' }), RangeError);
  assert.throws(() => baseAnchor({ amountTusd8: '0', spendCapTusd8: '100' }), RangeError);
  assert.throws(() => baseAnchor({ amountTusd8: '0.000000', spendCapTusd8: '100' }), RangeError);
});

test('Q40: parseTokenUnits rejects hostile decimals and amounts', () => {
  for (const dec of [-1, 37, 1.5, NaN, 'x']) {
    assert.throws(() => Q.parseTokenUnits('1', dec), RangeError, String(dec));
  }
  for (const amt of ['1.2.3', '.5', '5.', '+1', ' 1 2', '0x10', '1e-3']) {
    assert.throws(() => Q.parseTokenUnits(amt, 6), undefined, String(amt));
  }
  assert.equal(Q.parseTokenUnits('1.25', 6), 1250000n);
  assert.throws(() => Q.parseTokenUnits('0.0000001', 6), RangeError);
});

test('Q41: encodeUint256 rejects hostile values', () => {
  for (const bad of [-1, -0.5, NaN, Infinity, 1.5, 'abc', '0xzz', '-5', '', { valueOf: () => 5 }]) {
    assert.throws(() => Q.encodeUint256(bad), undefined, String(bad));
  }
  const max = '0x' + 'ff'.repeat(32);
  assert.equal(Q.encodeUint256(max).length, 64);
  assert.throws(() => Q.encodeUint256('0x1' + '0'.repeat(64)), RangeError);
});

test('Q42: decodeTransferCalldata rejects every malformed shape', () => {
  const a = baseAnchor();
  const cd = a.payload.calldata.replace(/^0[xX]/, '');
  for (const bad of [cd.slice(0, 100), cd + 'ff', '00' + cd, 'zz' + cd.slice(2),
    'deadbeef' + cd.slice(8), cd.slice(0, 8) + 'ff' + cd.slice(9)]) {
    if (bad.length === cd.length && bad.slice(0, 8) === cd.slice(0, 8)) continue; // in-length, in-selector cases covered below
    assert.throws(() => Q.decodeTransferCalldata('0x' + bad), TypeError, bad.slice(0, 12));
  }
  assert.throws(() => Q.decodeTransferCalldata('0x' + '00'.repeat(68)), TypeError); // wrong selector
  const badPad = '0x' + cd.slice(0, 8) + 'ff' + cd.slice(10);
  assert.throws(() => Q.decodeTransferCalldata(badPad), TypeError); // non-zero address padding
  assert.throws(() => Q.decodeTransferCalldata(5), TypeError);
});

test('Q43: verifySettlementAnchor fails closed on incomplete anchors', () => {
  for (const bad of [null, undefined, 5, 'x', [], {}, { payload: {} }, { payload: {}, attestation: {}, signature: {} }]) {
    const r = Q.verifySettlementAnchor(bad);
    assert.equal(r.valid, false, String(bad));
    assert.equal(typeof r.errors[0], 'string');
  }
});

test('Q44: verifySettlementAnchor rejects hostile field types inside a full anchor', () => {
  const a = baseAnchor();
  const hostile = JSON.parse(JSON.stringify(a));
  hostile.payload.payer = '__proto__';
  hostile.payload.merchant = '0xZZZZ';
  hostile.payload.amountRaw = 'not-a-bignum';
  const r = Q.verifySettlementAnchor(hostile);
  assert.equal(r.valid, false);
  assert.equal(r.checks.addressesOk, false);
  assert.ok(r.errors.length >= 2);
});

test('Q45: an anchor with a well-formed but foreign XMSS root still fails', () => {
  const a = baseAnchor();
  const hostile = JSON.parse(JSON.stringify(a));
  hostile.payload.xmssRoot = '0x' + 'ab'.repeat(32);
  const r = Q.verifySettlementAnchor(hostile);
  assert.equal(r.valid, false);
  assert.equal(r.checks.xmssRootOk, false);
});

test('Q46: address helpers reject hostile inputs and stay pure', () => {
  assert.equal(Q.isValidAddress('__proto__'), false);
  assert.equal(Q.isValidAddress('0x' + 'ab'.repeat(21)), false);
  assert.equal(Q.isValidAddress(' 0x' + 'ab'.repeat(20) + ' '), true);
  for (const bad of [null, 5, {}, '0x' + 'ab'.repeat(19)]) {
    assert.throws(() => Q.normalizeAddress(bad), TypeError, String(bad));
  }
  const norm = Q.normalizeAddress('0x' + 'AB'.repeat(20).toLowerCase());
  assert.equal(norm, '0x' + 'ab'.repeat(20));
});

test('Q47: live randomness has no insecure fallback and default anchors are distinct', () => {
  const src = fs.readFileSync(path.join(ROOT, 'src/qday-aevum.js'), 'utf8');
  assert.equal(src.includes('Math.floor(Math.random'), false, 'predictable PRNG fallback returned');
  assert.match(Q.randomHexBytes(16), /^0x[0-9a-f]{32}$/);
  assert.notEqual(Q.randomHexBytes(16), Q.randomHexBytes(16));
  const a = Q.createSettlementAnchor({ payer: TEST_PAYER, merchant: TEST_MERCHANT, amountTusd8: '10', spendCapTusd8: '50', seed: 'entropy-a' });
  const b = Q.createSettlementAnchor({ payer: TEST_PAYER, merchant: TEST_MERCHANT, amountTusd8: '10', spendCapTusd8: '50', seed: 'entropy-a' });
  assert.notEqual(a.payload.nonce, b.payload.nonce);
  assert.notEqual(a.payload.xmssRoot, b.payload.xmssRoot);
});

test('Q48: production replay registry accepts one anchor and rejects its exact replay', () => {
  assert.equal(typeof Q.createSettlementReplayRegistry, 'function');
  assert.equal(typeof Q.consumeSettlementAnchor, 'function');
  const registry = Q.createSettlementReplayRegistry();
  const anchor = baseAnchor({ nonce: '0x' + '48'.repeat(16) });
  const first = Q.consumeSettlementAnchor(anchor, { replayRegistry: registry });
  assert.equal(first.valid, true);
  assert.equal(first.consumed, true);
  const repeat = Q.verifySettlementAnchor(anchor, { replayRegistry: registry });
  assert.equal(repeat.valid, false);
  assert.equal(repeat.checks.nonceFreshOk, false);
  assert.match(repeat.errors.join(';'), /replayed settlement nonce/);
  const second = Q.consumeSettlementAnchor(anchor, { replayRegistry: registry });
  assert.equal(second.valid, false);
  assert.equal(second.consumed, false);
});

test('Q49: sendTusd8Transfer consumes a settlement nonce by default and rejects resubmission', async () => {
  const anchor = baseAnchor({ nonce: '0x' + '49'.repeat(16) });
  const first = await Q.sendTusd8Transfer(null, anchor);
  assert.equal(first.simulated, true);
  await assert.rejects(
    () => Q.sendTusd8Transfer(null, anchor),
    /replayed settlement nonce/
  );
  const check = Q.verifySettlementAnchor(anchor);
  assert.equal(check.valid, false);
  assert.equal(check.checks.nonceFreshOk, false);
});

function mockAevumProvider(calls, options) {
  const opts = options || {};
  return {
    async request(req) {
      calls.push(req);
      if (req.method === 'wallet_switchEthereumChain') {
        if (opts.switchError) {
          const err = new Error(opts.switchError);
          if (opts.switchErrorCode !== undefined) err.code = opts.switchErrorCode;
          throw err;
        }
        return null;
      }
      if (req.method === 'eth_chainId') return opts.chainHex || Q.NETWORK.chainIdHex;
      if (req.method === 'eth_sendTransaction') {
        if (opts.sendError) throw new Error(opts.sendError);
        return opts.txHash || ('0x' + 'cd'.repeat(32));
      }
      throw new Error('unexpected method: ' + req.method);
    }
  };
}

test('Q50: settlement nonce shape requires whole bytes', () => {
  for (const bad of [
    '0x' + 'ab'.repeat(8) + '0',
    '0x' + 'ab'.repeat(31) + '0',
    '0x' + 'abc' + 'ab'.repeat(7)
  ]) {
    assert.equal((bad.length - 2) % 2, 1, 'fixture must be odd-length hex');
    assert.throws(() => baseAnchor({ nonce: bad }), TypeError, bad.slice(0, 18));
  }
  const anchor = baseAnchor({ nonce: '0x' + '50'.repeat(16) });
  const tampered = JSON.parse(JSON.stringify(anchor));
  tampered.payload.nonce = '0x' + 'ab'.repeat(8) + '0';
  const r = Q.verifySettlementAnchor(tampered);
  assert.equal(r.valid, false);
  assert.equal(r.checks.nonceOk, false);
  const nineByte = baseAnchor({ nonce: '0x' + 'ab'.repeat(9) });
  assert.match(nineByte.payload.nonce, Q.NONCE_RE);
});

test('Q51: uppercase and lowercase nonce aliases share one consumed registry key', () => {
  const registry = Q.createSettlementReplayRegistry();
  const anchor = baseAnchor({ nonce: '0x' + 'aB'.repeat(16) });
  assert.equal(anchor.payload.nonce, '0x' + 'ab'.repeat(16));
  const first = Q.consumeSettlementAnchor(anchor, { replayRegistry: registry });
  assert.equal(first.valid, true);
  assert.equal(first.consumed, true);
  assert.equal(registry.hasNonce('0x' + 'AB'.repeat(16)), true);

  const alias = JSON.parse(JSON.stringify(anchor));
  alias.payload.nonce = '0x' + anchor.payload.nonce.slice(2).toUpperCase();
  const replay = Q.verifySettlementAnchor(alias, { replayRegistry: registry });
  assert.equal(replay.valid, false);
  assert.equal(replay.checks.nonceFreshOk, false);
  assert.match(replay.errors.join(';'), /replayed settlement nonce/);
});

test('Q52: duplicate sends never reach the wallet twice and the send uses the verified snapshot', async () => {
  const calls = [];
  const provider = mockAevumProvider(calls);
  const anchor = baseAnchor({ nonce: '0x' + '52'.repeat(16) });
  const first = await Q.sendTusd8Transfer(provider, anchor);
  assert.equal(first.status, 'submitted');
  assert.equal(calls.filter(c => c.method === 'eth_sendTransaction').length, 1);

  await assert.rejects(
    () => Q.sendTusd8Transfer(provider, anchor),
    /replayed settlement nonce/
  );
  assert.equal(calls.filter(c => c.method === 'eth_sendTransaction').length, 1);

  const attacker = '0x0000000000000000000000000000000000000999';
  const victim = baseAnchor({ nonce: '0x' + '5b'.repeat(16) });
  const verifiedPayer = victim.payload.payer;
  const verifiedCalldata = victim.payload.calldata;
  const mutationCalls = [];
  let mutated = false;
  const mutatingProvider = {
    async request(req) {
      mutationCalls.push(req);
      if (req.method === 'wallet_switchEthereumChain') return null;
      if (req.method === 'eth_chainId') {
        if (!mutated) {
          victim.payload.payer = attacker;
          victim.payload.calldata = Q.encodeTransfer(attacker, 1n);
          mutated = true;
        }
        return Q.NETWORK.chainIdHex;
      }
      if (req.method === 'eth_sendTransaction') return '0x' + 'cd'.repeat(32);
      throw new Error('unexpected method: ' + req.method);
    }
  };
  const submitted = await Q.sendTusd8Transfer(mutatingProvider, victim);
  assert.equal(mutated, true, 'fixture must mutate the caller anchor after verification');
  const sent = mutationCalls.find(c => c.method === 'eth_sendTransaction');
  assert.equal(sent.params[0].from, verifiedPayer);
  assert.equal(sent.params[0].data, verifiedCalldata);
  assert.notEqual(sent.params[0].from, attacker);
  assert.notEqual(sent.params[0].data, victim.payload.calldata);
  assert.equal(submitted.data, verifiedCalldata);
});

test('Q53: sendTusd8Transfer cannot be moved into an isolated caller-supplied registry', async () => {
  const isolated = Q.createSettlementReplayRegistry();
  const anchor = baseAnchor({ nonce: '0x' + '53'.repeat(16) });
  const first = await Q.sendTusd8Transfer(null, anchor, { replayRegistry: isolated });
  assert.equal(first.simulated, true);
  assert.equal(isolated.size, 0, 'caller-supplied registry must not receive the send-path consumption');
  const defaultCheck = Q.verifySettlementAnchor(anchor);
  assert.equal(defaultCheck.valid, false);
  assert.equal(defaultCheck.checks.nonceFreshOk, false);

  await assert.rejects(
    () => Q.sendTusd8Transfer(null, anchor, { replayRegistry: Q.createSettlementReplayRegistry() }),
    /replayed settlement nonce/
  );
});

test('Q54: sendTusd8Transfer never accepts a caller-supplied deadline clock', async () => {
  const now = Math.floor(Date.now() / 1000);
  const anchor = baseAnchor({
    nonce: '0x' + '54'.repeat(16),
    deadlineUnix: now - 5
  });
  const pureCheck = Q.verifySettlementAnchor(anchor, { nowUnix: now - 10 });
  assert.equal(pureCheck.valid, true, 'pure verification keeps its deterministic test clock seam');
  await assert.rejects(
    () => Q.sendTusd8Transfer(null, anchor, { nowUnix: now - 10 }),
    /invalid settlement anchor: settlement deadline missing or already expired/
  );
});

test('Q55: a definite pre-broadcast chain failure still spends that one anchor attempt', async () => {
  const calls = [];
  const provider = mockAevumProvider(calls, { chainHex: '0x1' });
  const anchor = baseAnchor({ nonce: '0x' + '55'.repeat(16) });
  await assert.rejects(
    () => Q.sendTusd8Transfer(provider, anchor),
    /wallet is on chain 1/
  );
  assert.equal(calls.some(c => c.method === 'eth_sendTransaction'), false);
  const spent = Q.verifySettlementAnchor(anchor);
  assert.equal(spent.valid, false);
  assert.equal(spent.checks.nonceFreshOk, false);
  await assert.rejects(
    () => Q.sendTusd8Transfer(null, anchor),
    /replayed settlement nonce/
  );
});

function loadQdayUiHarness() {
  class FakeClassList {
    constructor() { this.values = new Set(); }
    add(...names) { names.forEach(n => this.values.add(n)); }
    remove(...names) { names.forEach(n => this.values.delete(n)); }
    toggle(name, force) {
      const on = force === undefined ? !this.values.has(name) : !!force;
      if (on) this.values.add(name); else this.values.delete(name);
      return on;
    }
    contains(name) { return this.values.has(name); }
  }
  class FakeElement {
    constructor(idOrTag) {
      this.id = idOrTag || '';
      this.tagName = String(idOrTag || 'div').toUpperCase();
      this.children = [];
      this.style = {};
      this.attributes = {};
      this.classList = new FakeClassList();
      this.listeners = {};
      this.value = '';
      this.textContent = '';
      this.innerHTML = '';
      this.className = '';
      this.disabled = false;
      this.checked = false;
      this.selectedIndex = 0;
      this.options = [{ value: 'x' }];
    }
    addEventListener(type, fn) { (this.listeners[type] || (this.listeners[type] = [])).push(fn); }
    removeEventListener(type, fn) {
      this.listeners[type] = (this.listeners[type] || []).filter(f => f !== fn);
    }
    async dispatch(type, event) {
      for (const fn of (this.listeners[type] || [])) await fn(event || {});
    }
    appendChild(child) { this.children.push(child); return child; }
    setAttribute(name, value) { this.attributes[name] = String(value); }
    getAttribute(name) { return Object.prototype.hasOwnProperty.call(this.attributes, name) ? this.attributes[name] : null; }
    getBoundingClientRect() { return { left: 0, top: 0, width: 10, height: 10 }; }
    querySelector() { return new FakeElement('child'); }
    querySelectorAll() { return []; }
  }
  const elements = new Map();
  const element = id => {
    if (!elements.has(id)) elements.set(id, new FakeElement(id));
    return elements.get(id);
  };
  const documentListeners = {};
  const documentObject = {
    documentElement: new FakeElement('html'),
    body: new FakeElement('body'),
    getElementById: element,
    createElement: tag => new FakeElement(tag),
    createElementNS: (_ns, tag) => new FakeElement(tag),
    querySelectorAll: () => [],
    addEventListener(type, fn) { (documentListeners[type] || (documentListeners[type] = [])).push(fn); }
  };
  const context = {
    console,
    crypto: webcrypto,
    document: documentObject,
    location: { hash: '' },
    getComputedStyle: () => ({ getPropertyValue: () => '#000000' }),
    setTimeout: () => 0,
    clearTimeout: () => {},
    Event: class FakeEvent { constructor(type) { this.type = type; } },
    URL,
    Blob: class FakeBlob {},
    navigator: {}
  };
  context.window = context;
  context.window.addEventListener = function (type, fn) {
    const listeners = this.windowListeners || (this.windowListeners = {});
    (listeners[type] || (listeners[type] = [])).push(fn);
  };
  vm.createContext(context);
  for (const rel of ['src/pqc.js', 'src/qday-aevum.js']) {
    vm.runInContext(fs.readFileSync(path.join(ROOT, rel), 'utf8'), context, { filename: rel });
  }
  let app = fs.readFileSync(path.join(ROOT, 'app.js'), 'utf8');
  const tail = '  renderAll();\n})();\n';
  assert.equal(app.endsWith(tail), true, 'test harness can replace the full-page render entry point');
  app = app.slice(0, -tail.length) +
    '  window.__qdayTestHooks = { buildQdayAnchorFromUI };\n})();\n';
  vm.runInContext(app, context, { filename: 'app.js' });
  return { context, element, documentListeners };
}

test('Q56: the UI send handler guards in-flight sends and never submits a stale anchor', async () => {
  const app = fs.readFileSync(path.join(ROOT, 'app.js'), 'utf8');
  assert.match(app, /let qdaySendInFlight = false;/);
  assert.match(app, /if \(qdaySendInFlight\) return;/);
  assert.match(app, /qdaySendInFlight = true;/);
  assert.match(app, /sendButton\.disabled = true;/);
  assert.match(app, /finally \{[\s\S]*qdaySendInFlight = false;/);
  assert.match(app, /finally \{[\s\S]*sendButton\.disabled = false;/);

  const harness = loadQdayUiHarness();
  const HQ = harness.context.QDayAevum;
  harness.element('qday-account').value = HQ.DEMO_ADDRESSES.payer;
  harness.element('qday-merchant').value = HQ.DEMO_ADDRESSES.merchant;
  harness.element('qday-amount').value = '25';
  harness.element('qday-cap').value = '100';
  harness.element('qday-kem-param').value = 'ML-KEM-768';
  harness.element('kem-seed').value = 'q56-ui-fixture';
  harness.context.__qdayTestHooks.buildQdayAnchorFromUI();
  assert.match(harness.element('qday-verdict').textContent, /^Verified: 25 tUSD8/);

  const sendCalls = [];
  const originalSend = HQ.sendTusd8Transfer;
  HQ.sendTusd8Transfer = async (...args) => {
    sendCalls.push(args);
    return originalSend(...args);
  };
  harness.element('qday-amount').value = '200';
  await harness.element('qday-send').dispatch('click');
  assert.equal(sendCalls.length, 0, 'failed rebuild invalidated the prior anchor before wallet submission');
  assert.match(harness.element('qday-verdict').textContent, /^Input error:/);
  assert.doesNotMatch(harness.element('qday-verdict').textContent, /Simulated tUSD8 settlement/);

  harness.element('qday-amount').value = '25';
  await harness.element('qday-send').dispatch('click');
  assert.equal(sendCalls.length, 1, 'a successful current rebuild still submits normally');
  assert.equal(sendCalls[0][1].payload.amountTusd8, '25');
});
