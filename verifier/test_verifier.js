"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const REPO_ROOT = path.resolve(__dirname, "..");
const VERIFIER_HTML_PATH = path.join(REPO_ROOT, "verifier", "verifier.html");
const CI_YML_PATH = path.join(REPO_ROOT, ".github", "workflows", "ci.yml");

const VERIFIER_HTML = fs.readFileSync(VERIFIER_HTML_PATH, "ascii");

// Extract inline <script> blocks from verifier/verifier.html.
function extractScripts(html) {
  const re = /<script[^>]*>([\s\S]*?)<\/script>/gi;
  const scripts = [];
  let match;
  while ((match = re.exec(html)) !== null) {
    scripts.push(match[1]);
  }
  return scripts;
}

// Lightweight DOM shim with zero innerHTML support to verify strict textContent rendering.
function createMockDom() {
  const byId = new Map();

  function makeClassList(el) {
    const set = new Set();
    return {
      add(...names) {
        for (const n of names) set.add(n);
        el._className = Array.from(set).join(" ");
      },
      remove(...names) {
        for (const n of names) set.delete(n);
        el._className = Array.from(set).join(" ");
      },
      contains(name) {
        return set.has(name);
      },
      _syncFromString(str) {
        set.clear();
        for (const part of String(str || "").split(/\s+/)) {
          if (part) set.add(part);
        }
        el._className = Array.from(set).join(" ");
      }
    };
  }

  function makeNode(nodeType, tagName) {
    const listeners = new Map();
    const node = {
      nodeType,
      tagName: tagName ? tagName.toUpperCase() : "",
      children: [],
      parentNode: null,
      _text: "",
      _className: "",
      value: "",
      checked: false,
      files: [],
      get firstChild() {
        return this.children.length > 0 ? this.children[0] : null;
      },
      get className() {
        return this._className;
      },
      set className(val) {
        this.classList._syncFromString(val);
      },
      get textContent() {
        if (this.nodeType === 3) {
          return this._text;
        }
        if (this.children.length === 0) {
          return this._text;
        }
        let out = this._text;
        for (const c of this.children) {
          out += c.textContent;
        }
        return out;
      },
      set textContent(val) {
        this.children = [];
        this._text = String(val === null || val === undefined ? "" : val);
      },
      appendChild(child) {
        if (child && child.nodeType === 11) {
          const kids = child.children.slice();
          child.children = [];
          for (const k of kids) {
            this.appendChild(k);
          }
          return child;
        }
        if (child) {
          child.parentNode = this;
          this.children.push(child);
        }
        return child;
      },
      removeChild(child) {
        const idx = this.children.indexOf(child);
        if (idx >= 0) {
          this.children.splice(idx, 1);
          child.parentNode = null;
        }
        return child;
      },
      addEventListener(type, fn) {
        if (!listeners.has(type)) {
          listeners.set(type, []);
        }
        listeners.get(type).push(fn);
      },
      dispatchEvent(ev) {
        const type = typeof ev === "string" ? ev : ev.type;
        const evt = typeof ev === "string" ? { type, preventDefault() {} } : ev;
        const list = listeners.get(type) || [];
        for (const fn of list) {
          fn(evt);
        }
      }
    };
    node.classList = makeClassList(node);
    return node;
  }

  function registerId(id, initialHidden) {
    const el = makeNode(1, "div");
    el.id = id;
    if (initialHidden) {
      el.classList.add("hidden");
    }
    byId.set(id, el);
    return el;
  }

  registerId("drop-json", false);
  registerId("drop-csv", false);
  registerId("drop-pdf", false);
  registerId("drop-pubkey", false);
  registerId("input-json", false);
  registerId("input-csv", false);
  registerId("input-pdf", false);
  registerId("input-pubkey-text", false);
  registerId("input-pubkey-file", false);
  registerId("input-json-only", false);
  registerId("status-json", false);
  registerId("status-csv", false);
  registerId("status-pdf", false);
  registerId("status-pubkey", false);
  registerId("progress-box", true);
  registerId("progress-phase", false);
  registerId("progress-detail", false);
  registerId("btn-verify", false);
  registerId("btn-print", true);
  registerId("btn-clear", false);
  registerId("results-root", true);
  registerId("verdict-banner", false);
  registerId("checks-tbody", false);
  registerId("scope-notice", false);
  registerId("section-metadata", false);
  registerId("metadata-grid", false);
  registerId("section-summary", false);
  registerId("summary-tbody", false);
  registerId("section-payments", true);
  registerId("payments-heading", false);
  registerId("payments-container", false);
  registerId("section-methodology", false);
  registerId("methodology-container", false);

  const document = {
    readyState: "complete",
    getElementById(id) {
      return byId.has(id) ? byId.get(id) : null;
    },
    createElement(tag) {
      return makeNode(1, tag);
    },
    createTextNode(text) {
      const n = makeNode(3, "");
      n._text = String(text === null || text === undefined ? "" : text);
      return n;
    },
    createDocumentFragment() {
      return makeNode(11, "");
    },
    addEventListener() {}
  };

  return { document, byId };
}

function loadVerifierSandbox(options) {
  const opts = options || {};
  const { document, byId } = createMockDom();
  const scripts = extractScripts(VERIFIER_HTML);
  assert.ok(scripts.length >= 1, "verifier.html must contain an inline script");

  const windowObj = {
    document,
    print() {}
  };

  const sandbox = {
    window: windowObj,
    document,
    crypto: opts.disableWebCrypto ? {} : crypto.webcrypto,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    Uint32Array,
    DataView,
    BigInt,
    Set,
    Map,
    Array,
    Object,
    String,
    Number,
    Boolean,
    Error,
    Promise,
    Math,
    JSON,
    parseInt,
    setTimeout,
    clearTimeout
  };
  vm.createContext(sandbox);
  for (const script of scripts) {
    vm.runInContext(script, sandbox);
  }
  return {
    api: windowObj.ZecAuditVerifier,
    document,
    byId,
    window: windowObj
  };
}

// =========================================================================
// Golden-Vector Ed25519 Signing & Fixture Builders
// =========================================================================

function generateEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ type: "spki", format: "der" });
  // Ed25519 SPKI DER ends with the raw 32-byte public key.
  const pkRaw = spki.subarray(spki.length - 32);
  const pkHex = Buffer.from(pkRaw).toString("hex");
  const fpHex = crypto.createHash("sha256").update(pkRaw).digest("hex").slice(0, 16);
  return { publicKey, privateKey, pkRaw, pkHex, fpHex };
}

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function signEd25519Hex(privateKey, msgBytes) {
  return crypto.sign(null, Buffer.from(msgBytes), privateKey).toString("hex");
}

function formatZat(zat) {
  const b = BigInt(zat);
  const whole = b / 100000000n;
  const frac = b % 100000000n;
  return `${whole.toString()}.${frac.toString().padStart(8, "0")}`;
}

const CLASSIFICATION_NO_RISK = "No automated risk flags triggered (not an AML/compliance clearance)";
const CLASSIFICATION_UNVERIFIABLE = "Insufficient information / Unverifiable";

function makeMethodology(schemaVersion, unscannedGaps) {
  const gaps = unscannedGaps || [];
  let dataCompleteness;
  if (gaps.length === 0) {
    dataCompleteness = "Data Completeness: The signature does not by itself prove that all historical donations to the wallet are included. Completeness depends on scanning from the true wallet creation (birthday) height through the target end height (see metadata.scanned_height_range) using a trustworthy, fully synced Zaino indexer, and on all transparent receipts occurring within consecutive dynamic gap-limit batches (metadata.transparent_gap_limit reflects the minimum effective gap limit across all covered heights, while latest_scan_run_id and latest_scan_at_utc refer to the latest scan run covering end_height). Export fails closed if any stored donation falls outside metadata.scanned_ranges.";
  } else {
    dataCompleteness = `Data Completeness: WARNING -- INCOMPLETE COVERAGE DETECTED. This database contains disjoint scanned block ranges with unscanned gaps (${gaps.join(", ")}). Export fails closed if any stored donation falls outside metadata.scanned_ranges (before start_height, inside an unscanned gap, or above end_height), so donations confirmed inside those unscanned block heights are not included in this report. Furthermore, completeness always depends on scanning from the true wallet creation (birthday) height through the target end height using a trustworthy, fully synced Zaino indexer (metadata.transparent_gap_limit reflects the minimum effective gap limit across all covered heights, while latest_scan_run_id and latest_scan_at_utc refer to the latest scan run covering end_height).`;
  }
  if (schemaVersion !== "1.0.0") {
    dataCompleteness += " When present, metadata.missing_prev_hash_override reports totals across recorded surviving scan runs contributing to covered height intervals (counts may still reflect overlapping rescans), while unrecorded_scan_runs discloses contributing runs lacking recorded override metadata (omitting missing_prev_hash_override means no contributing run recorded override metadata, never that the override was unused).";
  }
  if (schemaVersion === "1.2.0") {
    dataCompleteness += " When present, metadata.scan_integrity aggregates transparent quarantine counts/ranges and Sapling activation override provenance across recorded surviving scan runs contributing to covered height intervals (omitting metadata.scan_integrity or reporting unrecorded_scan_runs > 0 means scan integrity was not fully recorded, never that no quarantine or override occurred).";
  }
  const cryptographicIntegrity = schemaVersion === "1.0.0"
    ? "Cryptographic Integrity: The Ed25519 signature and SHA-256 digests (payload_sha256 and csv_sha256) prove only that audit_report.json and audit_report.csv have not been altered since they were signed by the holder of the Ed25519 signing key. A VALID verification result confirms tamper-evidence of the exported artifacts, not independent blockchain attestation."
    : "Cryptographic Integrity: The Ed25519 signatures and SHA-256 digests (payload_sha256, csv_sha256, and bundle_manifest.payload.pdf_sha256) prove only that audit_report.json, audit_report.csv, and audit_report.pdf have not been altered since they were signed by the holder of the Ed25519 signing key. A VALID verification result confirms tamper-evidence of the exported artifacts, not independent blockchain attestation.";
  return {
    verification_scope: "All shielded notes across Sapling, Orchard, and Ironwood (NU6.3) were detected locally via trial decryption using a read-only Unified Incoming Viewing Key (UIVK). Transparent external p2pkh receiving addresses (m/44'/133'/account'/0/i) were derived locally in consecutive dynamic gap-limit batches and queried against the local Zaino gRPC indexer until a full empty batch was observed. No seed phrase or spending key was ever requested, and no viewing key material was logged, persisted in SQLite, or transmitted over any network.",
    cryptographic_integrity: cryptographicIntegrity,
    data_completeness: dataCompleteness,
    shielded_pool_limitations: "Zcash shielded pools (Sapling, Orchard, and Ironwood) cryptographically conceal sender addresses and funding provenance on-chain. An Incoming Viewing Key proves receipt of confirmed funds and exact amounts, but cannot cryptographically identify the sender or source pool for shielded transactions or shielded-to-transparent deshielding outputs. Such transactions are explicitly labeled as 'Insufficient information / Unverifiable' with sender_identified set to false. Any decrypted memo text is self-declared free text from the sender (not cryptographic proof of identity) and is redacted by default unless --include-memos is explicitly enabled.",
    classification_definitions: [
      {
        label: CLASSIFICATION_NO_RISK,
        meaning: "Observable transparent inputs or coinbase origins were inspected with no automated risk flags triggered in local verification scope. This is NOT an AML, KYC, or legal compliance clearance, and real-world identity cannot be established from chain data alone."
      },
      {
        label: "Potential risk indicators detected",
        meaning: "Observable on-chain data triggered a locally configured review indicator requiring manual compliance follow-up."
      },
      {
        label: "High-risk association detected",
        meaning: "Observable transparent input data matched a verified high-risk indicator under local screening rules."
      },
      {
        label: CLASSIFICATION_UNVERIFIABLE,
        meaning: "Sender address or funding provenance is cryptographically hidden (e.g., Sapling, Orchard, Ironwood, or shielded-funded transparent output) and cannot be verified from viewing keys alone."
      }
    ]
  };
}

function makeV02DataCompleteness(unscannedGaps) {
  if (!unscannedGaps || unscannedGaps.length === 0) {
    return "Data Completeness: The signature does not by itself prove that all historical donations to the wallet are included. Completeness depends on scanning from the true wallet creation (birthday) height through the target end height (see metadata.scanned_height_range) using a trustworthy, fully synced Zaino indexer, and on all transparent receipts occurring within consecutive dynamic gap-limit batches.";
  }
  return `Data Completeness: WARNING -- INCOMPLETE COVERAGE DETECTED. This database contains disjoint scanned block ranges with unscanned gaps (${unscannedGaps.join(", ")}). Any donations confirmed inside those unscanned block heights are NOT included in this report. Furthermore, completeness always depends on scanning from the true wallet creation (birthday) height through the target end height using a trustworthy, fully synced Zaino indexer.`;
}

function makePayment(overrides) {
  const base = {
    network: "regtest",
    txid: "aa".repeat(32),
    pool: "ironwood",
    output_index: 0,
    amount_zat: 150000000,
    amount_zec: formatZat(150000000),
    block_height: 108,
    confirmations: 3,
    detected: true,
    sender_identified: false,
    verification_status: "Cryptographically Verified Receipt (Shielded Unverifiable Origin)",
    risk_assessment: "Insufficient on-chain visibility for automated risk screening",
    classification: CLASSIFICATION_UNVERIFIABLE,
    limitations: "Ironwood shielded transaction.",
    memo_status: "empty",
    memo: null
  };
  return Object.assign(base, overrides || {});
}

function summarizePayments(payments) {
  const pools = {
    transparent: [0, 0n],
    sapling: [0, 0n],
    orchard: [0, 0n],
    ironwood: [0, 0n]
  };
  for (const p of payments) {
    pools[p.pool][0] += 1;
    pools[p.pool][1] += BigInt(p.amount_zat);
  }
  const totalCount = pools.transparent[0] + pools.sapling[0] + pools.orchard[0] + pools.ironwood[0];
  const totalZat = pools.transparent[1] + pools.sapling[1] + pools.orchard[1] + pools.ironwood[1];
  const fmt = ([c, z]) => ({
    count: c,
    total_zat: z,
    total_zec: formatZat(z)
  });
  return {
    transparent: fmt(pools.transparent),
    sapling: fmt(pools.sapling),
    orchard: fmt(pools.orchard),
    ironwood: fmt(pools.ironwood),
    total: fmt([totalCount, totalZat])
  };
}

const CSV_WS_INVIS_RE = /[\s\u0085\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/;
function sanitizeCsvCell(val) {
  const s = val === null || val === undefined ? "" : String(val);
  if (s.length === 0) return "";
  const first = s[0];
  let dangerous = first === "=" || first === "+" || first === "-" || first === "@" ||
    first === "\t" || first === "\r" || first === "\n";
  if (!dangerous) {
    for (let i = 0; i < s.length; i++) {
      if (!CSV_WS_INVIS_RE.test(s[i])) {
        if (s[i] === "=" || s[i] === "+" || s[i] === "-" || s[i] === "@") {
          dangerous = true;
        }
        break;
      }
    }
  }
  return dangerous ? `'${s}` : s;
}

function encodeCsvField(v) {
  return /[,"\r\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
}

function buildExpectedCsvBytes(payments, includeMemos) {
  const ordered = payments.slice().sort((a, b) => {
    if (a.block_height !== b.block_height) return a.block_height < b.block_height ? -1 : 1;
    if (a.txid !== b.txid) return a.txid < b.txid ? -1 : 1;
    if (a.pool !== b.pool) return a.pool < b.pool ? -1 : 1;
    return a.output_index - b.output_index;
  });
  const header = [
    "network", "block_height", "confirmations", "txid", "pool",
    "output_index", "amount_zat", "amount_zec", "detected",
    "sender_identified", "verification_status", "risk_assessment",
    "classification", "limitations", "memo_status"
  ];
  if (includeMemos) header.push("memo");
  const lines = [header.join(",")];
  for (const p of ordered) {
    const row = [
      sanitizeCsvCell(p.network),
      String(p.block_height),
      p.confirmations === null || p.confirmations === undefined ? "" : String(p.confirmations),
      sanitizeCsvCell(p.txid),
      sanitizeCsvCell(p.pool),
      String(p.output_index),
      String(p.amount_zat),
      p.amount_zec,
      p.detected ? "true" : "false",
      p.sender_identified ? "true" : "false",
      sanitizeCsvCell(p.verification_status || ""),
      sanitizeCsvCell(p.risk_assessment || ""),
      sanitizeCsvCell(p.classification),
      sanitizeCsvCell(p.limitations),
      sanitizeCsvCell(p.memo_status)
    ];
    if (includeMemos) row.push(sanitizeCsvCell(p.memo || ""));
    lines.push(row.map(encodeCsvField).join(","));
  }
  return new Uint8Array(Buffer.from(lines.join("\n") + "\n", "utf8"));
}

// Convert BigInt values to raw JSON integer tokens when serializing.
function stringifyWithBigInt(val) {
  if (typeof val === "bigint") return val.toString();
  if (val === null || val === undefined) return "null";
  if (typeof val === "boolean" || typeof val === "number" || typeof val === "string") {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return "[" + val.map(stringifyWithBigInt).join(",") + "]";
  }
  const keys = Object.keys(val).filter((k) => val[k] !== undefined);
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + stringifyWithBigInt(val[k])).join(",") + "}";
}

function makeMetadata(kp, schemaVersion, overrides) {
  const base = {
    tool_name: "zecaudit",
    tool_version: "0.2.7",
    report_schema_version: schemaVersion,
    report_id: "zecaudit-00000000-0000-4000-8000-000000000001",
    signing_key_fingerprint: kp.fpHex,
    issuer: "Test Foundation",
    network: "regtest",
    start_height: 1,
    end_height: 110,
    scanned_height_range: "1..=110",
    scanned_ranges: ["1..=110"],
    unscanned_gaps: [],
    coverage_complete: true,
    min_confirmations_applied: 1,
    excluded_unconfirmed_count: 0,
    end_block_hash: "11".repeat(32),
    transparent_gap_limit: 20,
    latest_scan_run_id: 1,
    latest_scan_at_utc: "2026-01-01T00:00:00Z",
    total_scan_runs: 1,
    memos_included: false,
    generated_at_utc: "2026-01-01T00:01:00Z"
  };
  if (schemaVersion === "1.1.0" || schemaVersion === "1.2.0") {
    base.pool_coverage = {
      transparent: { status: "scanned", scanned_ranges: ["1..=110"] },
      sapling: { status: "scanned", scanned_ranges: ["1..=110"] },
      orchard: { status: "scanned", scanned_ranges: ["1..=110"] },
      ironwood: { status: "scanned", scanned_ranges: ["1..=110"] }
    };
  }
  if (schemaVersion === "1.2.0") {
    base.scan_integrity = {
      quarantine: {
        transparent_stream_incomplete: false,
        quarantined_txs: 0,
        affected_scan_runs: 0
      },
      sapling_activation_override: {
        used: false,
        affected_scan_runs: 0
      }
    };
  }
  return Object.assign(base, overrides || {});
}

function buildSignedBundle(api, kp, options) {
  const opts = options || {};
  const schemaVersion = opts.schemaVersion || "1.1.0";
  const payments = opts.payments !== undefined ? opts.payments : [
    makePayment({
      txid: "aa".repeat(32),
      pool: "transparent",
      output_index: 0,
      amount_zat: 25000000,
      amount_zec: formatZat(25000000),
      block_height: 110,
      confirmations: 1,
      sender_identified: true,
      verification_status: "Cryptographically Verified Receipt (Transparent Inputs Inspected)",
      risk_assessment: "No automated risk indicators triggered",
      classification: CLASSIFICATION_NO_RISK,
      limitations: "Transparent inputs inspected.",
      memo_status: "not_applicable",
      memo: null
    }),
    makePayment({
      txid: "bb".repeat(32),
      pool: "sapling",
      output_index: 1,
      amount_zat: 75000000,
      amount_zec: formatZat(75000000),
      block_height: 108,
      confirmations: 3,
      memo_status: opts.memosIncluded ? "text" : "empty",
      memo: opts.memosIncluded ? "Grant Memo" : null
    }),
    makePayment({
      txid: "cc".repeat(32),
      pool: "ironwood",
      output_index: 1,
      amount_zat: 150000000,
      amount_zec: formatZat(150000000),
      block_height: 108,
      confirmations: 3,
      memo_status: "empty",
      memo: null
    })
  ];
  const metadata = makeMetadata(
    kp,
    schemaVersion,
    Object.assign(
      { memos_included: Boolean(opts.memosIncluded) },
      opts.metadataOverrides || {}
    )
  );
  const methodology = opts.methodology || makeMethodology(schemaVersion, metadata.unscanned_gaps || []);
  const summary = opts.summary || summarizePayments(payments);
  const csvBytes = opts.csvBytes !== undefined
    ? opts.csvBytes
    : buildExpectedCsvBytes(payments, Boolean(metadata.memos_included));
  const csvSha256 = opts.csvSha256 !== undefined ? opts.csvSha256 : sha256Hex(csvBytes);
  const pdfBytes = opts.pdfBytes !== undefined
    ? opts.pdfBytes
    : new Uint8Array(Buffer.from("%PDF-1.4\n% synthetic test pdf\n%%EOF\n", "ascii"));

  // Build unsigned report matching verifier's canonical shape (using BigInt).
  const canonicalReport = {
    metadata: Object.assign(
      {
        report_id: null,
        signing_key_fingerprint: null,
        issuer: null,
        scanned_ranges: [],
        unscanned_gaps: null,
        coverage_complete: null,
        min_confirmations_applied: null,
        excluded_unconfirmed_count: null,
        pool_coverage: null,
        missing_prev_hash_override: null,
        scan_integrity: null
      },
      metadata
    ),
    methodology_and_limitations: methodology,
    summary: {
      transparent: { count: BigInt(summary.transparent.count), total_zat: BigInt(summary.transparent.total_zat), total_zec: summary.transparent.total_zec },
      sapling: { count: BigInt(summary.sapling.count), total_zat: BigInt(summary.sapling.total_zat), total_zec: summary.sapling.total_zec },
      orchard: { count: BigInt(summary.orchard.count), total_zat: BigInt(summary.orchard.total_zat), total_zec: summary.orchard.total_zec },
      ironwood: { count: BigInt(summary.ironwood.count), total_zat: BigInt(summary.ironwood.total_zat), total_zec: summary.ironwood.total_zec },
      total: { count: BigInt(summary.total.count), total_zat: BigInt(summary.total.total_zat), total_zec: summary.total.total_zec }
    },
    payments: payments.map((p) => Object.assign(
      {
        confirmations: null,
        verification_status: null,
        risk_assessment: null,
        memo: null
      },
      p,
      {
        output_index: BigInt(p.output_index),
        amount_zat: BigInt(p.amount_zat),
        block_height: BigInt(p.block_height),
        confirmations: p.confirmations === null || p.confirmations === undefined ? null : BigInt(p.confirmations)
      }
    )),
    csv_sha256: csvSha256
  };
  canonicalReport.metadata.start_height = BigInt(canonicalReport.metadata.start_height);
  canonicalReport.metadata.end_height = BigInt(canonicalReport.metadata.end_height);
  canonicalReport.metadata.transparent_gap_limit = BigInt(canonicalReport.metadata.transparent_gap_limit);
  canonicalReport.metadata.latest_scan_run_id = BigInt(canonicalReport.metadata.latest_scan_run_id);
  canonicalReport.metadata.total_scan_runs = BigInt(canonicalReport.metadata.total_scan_runs);
  if (canonicalReport.metadata.min_confirmations_applied !== null) {
    canonicalReport.metadata.min_confirmations_applied = BigInt(canonicalReport.metadata.min_confirmations_applied);
  }
  if (canonicalReport.metadata.excluded_unconfirmed_count !== null) {
    canonicalReport.metadata.excluded_unconfirmed_count = BigInt(canonicalReport.metadata.excluded_unconfirmed_count);
  }
  if (canonicalReport.metadata.missing_prev_hash_override !== null) {
    const ov = canonicalReport.metadata.missing_prev_hash_override;
    canonicalReport.metadata.missing_prev_hash_override = {
      used: Boolean(ov.used),
      affected_scan_runs: BigInt(ov.affected_scan_runs),
      missing_prev_hash_blocks: BigInt(ov.missing_prev_hash_blocks),
      unrecorded_scan_runs: ov.unrecorded_scan_runs === undefined || ov.unrecorded_scan_runs === null
        ? null
        : BigInt(ov.unrecorded_scan_runs)
    };
  }
  if (canonicalReport.metadata.scan_integrity === undefined) {
    canonicalReport.metadata.scan_integrity = null;
  }
  if (canonicalReport.metadata.scan_integrity !== null) {
    const si = canonicalReport.metadata.scan_integrity;
    const q = si.quarantine;
    const ov = si.sapling_activation_override;
    canonicalReport.metadata.scan_integrity = {
      quarantine: {
        transparent_stream_incomplete: Boolean(q.transparent_stream_incomplete),
        quarantined_txs: BigInt(q.quarantined_txs),
        affected_scan_runs: BigInt(q.affected_scan_runs),
        affected_height_ranges: Array.isArray(q.affected_height_ranges) ? q.affected_height_ranges.slice() : []
      },
      sapling_activation_override: {
        used: Boolean(ov.used),
        affected_scan_runs: BigInt(ov.affected_scan_runs),
        expected_height: ov.expected_height === undefined || ov.expected_height === null
          ? null
          : BigInt(ov.expected_height),
        reported_heights: Array.isArray(ov.reported_heights) ? ov.reported_heights.map((h) => BigInt(h)) : []
      },
      unrecorded_scan_runs: si.unrecorded_scan_runs === undefined || si.unrecorded_scan_runs === null
        ? null
        : BigInt(si.unrecorded_scan_runs)
    };
  }

  // Remove null optional metadata keys from JSON output (matches skip_serializing_if).
  const jsonMetadata = {};
  for (const k of Object.keys(metadata)) {
    if (metadata[k] !== undefined && metadata[k] !== null) {
      if (k === "scanned_ranges" && metadata[k].length === 0) continue;
      jsonMetadata[k] = metadata[k];
    }
  }
  const jsonPayments = payments.map((p) => {
    const out = {};
    for (const k of Object.keys(p)) {
      if (p[k] === undefined) continue;
      if ((k === "confirmations" || k === "verification_status" || k === "risk_assessment") && p[k] === null) continue;
      out[k] = p[k];
    }
    if (!Object.prototype.hasOwnProperty.call(out, "memo")) out.memo = null;
    return out;
  });

  const payloadBytes = api.buildCanonicalPayloadBytes(canonicalReport);
  const payloadSha256 = sha256Hex(payloadBytes);
  const sigHex = signEd25519Hex(kp.privateKey, payloadBytes);

  const reportObj = {
    metadata: jsonMetadata,
    methodology_and_limitations: methodology,
    summary,
    payments: jsonPayments,
    csv_sha256: csvSha256,
    signature: {
      algorithm: "Ed25519",
      public_key_hex: kp.pkHex,
      payload_sha256: payloadSha256,
      signature_hex: sigHex
    }
  };

  if ((schemaVersion === "1.1.0" || schemaVersion === "1.2.0") && !opts.omitBundleManifest) {
    const manifestPayload = {
      bundle_schema_version: schemaVersion,
      report_id: metadata.report_id || "",
      signing_key_fingerprint: kp.fpHex,
      report_payload_sha256: payloadSha256,
      report_signature_hex: sigHex,
      csv_sha256: csvSha256,
      csv_bytes: BigInt(opts.manifestCsvBytes !== undefined ? opts.manifestCsvBytes : csvBytes.length),
      pdf_sha256: opts.manifestPdfSha256 !== undefined ? opts.manifestPdfSha256 : sha256Hex(pdfBytes),
      pdf_bytes: BigInt(opts.manifestPdfBytes !== undefined ? opts.manifestPdfBytes : pdfBytes.length)
    };
    const manifestBytes = api.buildCanonicalBundleManifestBytes(manifestPayload);
    reportObj.bundle_manifest = {
      payload: manifestPayload,
      signature: {
        algorithm: "Ed25519",
        public_key_hex: kp.pkHex,
        payload_sha256: sha256Hex(manifestBytes),
        signature_hex: signEd25519Hex(kp.privateKey, manifestBytes)
      }
    };
  }

  const jsonBytes = new Uint8Array(Buffer.from(stringifyWithBigInt(reportObj), "utf8"));
  return { reportObj, jsonBytes, csvBytes, pdfBytes };
}

function makeLegacyCsvBytes(payments, includeMemos) {
  const header = [
    "network", "block_height", "txid", "pool", "output_index",
    "amount_zat", "amount_zec", "detected", "sender_identified",
    "classification", "limitations", "memo_status"
  ];
  if (includeMemos) header.push("memo");
  const lines = [header.join(",")];
  for (const p of payments) {
    const row = [
      p.network, String(p.block_height), p.txid, p.pool, String(p.output_index),
      String(p.amount_zat), p.amount_zec, String(p.detected), String(p.sender_identified),
      p.classification, p.limitations, p.memo_status
    ];
    if (includeMemos) row.push(p.memo || "");
    lines.push(row.map(encodeCsvField).join(","));
  }
  return new Uint8Array(Buffer.from(lines.join("\n") + "\n", "utf8"));
}

function hasCheck(res, nameFragment, status) {
  return res.checks.some((c) => c.name.includes(nameFragment) && c.status === status);
}

// =========================================================================
// Test Runner
// =========================================================================

const tests = [];
function test(name, fn) {
  tests.push({ name, fn });
}

test("issue10_valid_schema_1_0_0_pinned_and_unpinned", async () => {
  const { api } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();
  const b = buildSignedBundle(api, kp, { schemaVersion: "1.0.0" });

  const pinned = await api.verifyAuditBundle({
    jsonBytes: b.jsonBytes,
    csvBytes: b.csvBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(pinned.valid, true);
  assert.equal(pinned.statusCode, "VALID_PINNED_PDF_NOT_COVERED");
  assert.equal(pinned.csvVerified, true);
  assert.equal(pinned.isLegacy, false);
  assert.match(pinned.statusTitle, /PDF NOT COVERED BY SCHEMA 1\.0\.0/);

  const unpinned = await api.verifyAuditBundle({
    jsonBytes: b.jsonBytes,
    csvBytes: b.csvBytes
  });
  assert.equal(unpinned.valid, true);
  assert.equal(unpinned.statusCode, "VALID_UNPINNED_PDF_NOT_COVERED");
  assert.equal(unpinned.statusLevel, "warn");
});

test("issue10_valid_schema_1_1_0_full_bundle_and_purejs_sha256_fallback", async () => {
  const { api } = loadVerifierSandbox({ disableWebCrypto: true });
  const kp = generateEd25519Keypair();
  const b = buildSignedBundle(api, kp, { schemaVersion: "1.1.0" });

  const res = await api.verifyAuditBundle({
    jsonBytes: b.jsonBytes,
    csvBytes: b.csvBytes,
    pdfBytes: b.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(res.valid, true);
  assert.equal(res.statusCode, "VALID_PINNED");
  assert.equal(res.statusLevel, "pass");
  assert.equal(res.csvVerified, true);
  assert.equal(res.pdfVerified, true);
  assert.equal(res.isLegacy, false);
  assert.ok(res.checks.some((c) => c.detail.includes("Pure-JS fallback")));
});

test("issue10_csv_formula_and_bidi_sanitization_parity", async () => {
  const { api } = loadVerifierSandbox();
  assert.equal(api.sanitizeCsvCell("=SUM(A1:A2)"), "'=SUM(A1:A2)");
  assert.equal(api.sanitizeCsvCell("\u202E=1+1"), "'\u202E=1+1");
  assert.equal(api.sanitizeCsvCell("\u0085+cmd"), "'\u0085+cmd");
  assert.equal(api.sanitizeCsvCell("normal text"), "normal text");

  const kp = generateEd25519Keypair();
  const memoPay = makePayment({
    txid: "dd".repeat(32),
    pool: "ironwood",
    output_index: 0,
    block_height: 109,
    confirmations: 2,
    memo_status: "text",
    memo: "\u202E=1+1, \"quoted\""
  });
  const b = buildSignedBundle(api, kp, {
    schemaVersion: "1.1.0",
    payments: [memoPay],
    memosIncluded: true
  });
  const res = await api.verifyAuditBundle({
    jsonBytes: b.jsonBytes,
    csvBytes: b.csvBytes,
    pdfBytes: b.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(res.valid, true);
  assert.equal(res.statusCode, "VALID_PINNED");
});

test("issue10_rejects_prototype_key_payloads_and_allowlist_bypass", async () => {
  const { api } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();

  // 1. __proto__, constructor, toString as JSON keys must be rejected cleanly without polluting Object.prototype.
  for (const evilKey of ["__proto__", "constructor", "toString", "valueOf"]) {
    const raw = `{"${evilKey}":{"polluted":true},"metadata":{}}`;
    const res = await api.verifyAuditBundle({
      jsonBytes: new Uint8Array(Buffer.from(raw, "utf8"))
    });
    assert.equal(res.valid, false, `key ${evilKey} must be rejected`);
    assert.equal(Object.prototype.polluted, undefined, "Object.prototype must stay unpolluted");
    assert.equal(({}).polluted, undefined);
  }

  // 2. Prototype keys in allowlisted enum fields must fail closed.
  for (const badVal of ["__proto__", "constructor", "toString", "hasOwnProperty"]) {
    const b = buildSignedBundle(api, kp, {
      schemaVersion: "1.0.0",
      metadataOverrides: { report_schema_version: badVal }
    });
    const res = await api.verifyAuditBundle({
      jsonBytes: b.jsonBytes,
      csvBytes: b.csvBytes,
      expectedPubkeyText: kp.pkHex
    });
    assert.equal(res.valid, false, `schema version ${badVal} must be rejected`);

    const bNet = buildSignedBundle(api, kp, {
      schemaVersion: "1.0.0",
      metadataOverrides: { network: badVal }
    });
    const resNet = await api.verifyAuditBundle({
      jsonBytes: bNet.jsonBytes,
      csvBytes: bNet.csvBytes,
      expectedPubkeyText: kp.pkHex
    });
    assert.equal(resNet.valid, false, `network ${badVal} must be rejected`);
  }

  // 3. parseStrictJson stores __proto__ as an own key on a null-prototype object.
  const parsed = api.parseStrictJson('{"__proto__":{"x":1},"constructor":"bad"}');
  assert.equal(Object.getPrototypeOf(parsed), null);
  assert.equal(Object.prototype.hasOwnProperty.call(parsed, "__proto__"), true);
  assert.throws(() => api.validateSignedReport(parsed), /Unknown field '__proto__'/);
});

test("issue10_prototype_pollution_all_allowlisted_fields", async () => {
  const { api } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();
  const evilValues = ["__proto__", "constructor", "toString", "valueOf"];

  function assertUnpolluted(label) {
    assert.equal(Object.prototype.polluted, undefined, `Object.prototype.polluted must remain undefined (${label})`);
    assert.equal(({}).polluted, undefined, `plain object .polluted must remain undefined (${label})`);
  }

  for (const evil of evilValues) {
    // 1. Top-level & nested JSON object keys.
    const nestedTargets = [
      ["top-level", (obj) => { obj[evil] = { polluted: true }; }],
      ["metadata", (obj) => { obj.metadata[evil] = { polluted: true }; }],
      ["methodology_and_limitations", (obj) => { obj.methodology_and_limitations[evil] = { polluted: true }; }],
      ["summary", (obj) => { obj.summary[evil] = { polluted: true }; }],
      ["summary.transparent", (obj) => { obj.summary.transparent[evil] = { polluted: true }; }],
      ["payments[0]", (obj) => { obj.payments[0][evil] = { polluted: true }; }],
      ["signature", (obj) => { obj.signature[evil] = { polluted: true }; }],
      ["bundle_manifest", (obj) => { obj.bundle_manifest[evil] = { polluted: true }; }],
      ["bundle_manifest.payload", (obj) => { obj.bundle_manifest.payload[evil] = { polluted: true }; }],
      ["pool_coverage", (obj) => { obj.metadata.pool_coverage[evil] = { polluted: true }; }],
      ["pool_coverage.transparent", (obj) => { obj.metadata.pool_coverage.transparent[evil] = { polluted: true }; }],
      ["missing_prev_hash_override", (obj) => {
        obj.metadata.missing_prev_hash_override = {
          used: false,
          affected_scan_runs: 0,
          missing_prev_hash_blocks: 0
        };
        obj.metadata.missing_prev_hash_override[evil] = { polluted: true };
      }]
    ];
    for (const [targetName, mutate] of nestedTargets) {
      const base = buildSignedBundle(api, kp, { schemaVersion: "1.1.0" });
      const rawObj = JSON.parse(Buffer.from(base.jsonBytes).toString("utf8"));
      mutate(rawObj);
      // Use string injection for "__proto__" so it is an actual JSON key on the wire.
      let jsonStr;
      if (evil === "__proto__") {
        const baseStr = Buffer.from(base.jsonBytes).toString("utf8");
        if (targetName === "top-level") {
          jsonStr = baseStr.replace("{", '{"__proto__":{"polluted":true},');
        } else if (targetName === "metadata") {
          jsonStr = baseStr.replace('"metadata":{', '"metadata":{"__proto__":{"polluted":true},');
        } else if (targetName === "methodology_and_limitations") {
          jsonStr = baseStr.replace('"methodology_and_limitations":{', '"methodology_and_limitations":{"__proto__":{"polluted":true},');
        } else if (targetName === "summary") {
          jsonStr = baseStr.replace('"summary":{', '"summary":{"__proto__":{"polluted":true},');
        } else if (targetName === "summary.transparent") {
          jsonStr = baseStr.replace('"transparent":{"count":', '"transparent":{"__proto__":{"polluted":true},"count":');
        } else if (targetName === "payments[0]") {
          jsonStr = baseStr.replace('"payments":[{', '"payments":[{"__proto__":{"polluted":true},');
        } else if (targetName === "signature") {
          jsonStr = baseStr.replace('"signature":{', '"signature":{"__proto__":{"polluted":true},');
        } else if (targetName === "bundle_manifest") {
          jsonStr = baseStr.replace('"bundle_manifest":{', '"bundle_manifest":{"__proto__":{"polluted":true},');
        } else if (targetName === "bundle_manifest.payload") {
          jsonStr = baseStr.replace('"bundle_manifest":{"payload":{', '"bundle_manifest":{"payload":{"__proto__":{"polluted":true},');
        } else if (targetName === "pool_coverage") {
          jsonStr = baseStr.replace('"pool_coverage":{', '"pool_coverage":{"__proto__":{"polluted":true},');
        } else if (targetName === "pool_coverage.transparent") {
          jsonStr = baseStr.replace('"pool_coverage":{"transparent":{', '"pool_coverage":{"transparent":{"__proto__":{"polluted":true},');
        } else {
          jsonStr = baseStr.replace(
            '"pool_coverage":{',
            '"missing_prev_hash_override":{"__proto__":{"polluted":true},"used":false,"affected_scan_runs":0,"missing_prev_hash_blocks":0},"pool_coverage":{'
          );
        }
      } else {
        jsonStr = stringifyWithBigInt(rawObj);
      }
      const res = await api.verifyAuditBundle({
        jsonBytes: new Uint8Array(Buffer.from(jsonStr, "utf8")),
        csvBytes: base.csvBytes,
        pdfBytes: base.pdfBytes,
        expectedPubkeyText: kp.pkHex
      });
      assert.equal(res.valid, false, `${evil} as key in ${targetName} must fail`);
      assertUnpolluted(`key:${targetName}:${evil}`);
    }

    // 2. metadata.report_schema_version
    const bSchema = buildSignedBundle(api, kp, {
      schemaVersion: "1.0.0",
      metadataOverrides: { report_schema_version: evil }
    });
    const resSchema = await api.verifyAuditBundle({
      jsonBytes: bSchema.jsonBytes,
      csvBytes: bSchema.csvBytes,
      expectedPubkeyText: kp.pkHex
    });
    assert.equal(resSchema.valid, false, `report_schema_version=${evil} must fail`);
    assertUnpolluted(`schema:${evil}`);

    // 3. metadata.network
    const bNet = buildSignedBundle(api, kp, {
      schemaVersion: "1.1.0",
      metadataOverrides: { network: evil }
    });
    const resNet = await api.verifyAuditBundle({
      jsonBytes: bNet.jsonBytes,
      csvBytes: bNet.csvBytes,
      pdfBytes: bNet.pdfBytes,
      expectedPubkeyText: kp.pkHex
    });
    assert.equal(resNet.valid, false, `network=${evil} must fail`);
    assertUnpolluted(`network:${evil}`);

    // 4. payment pool
    const badPoolPay = makePayment({ pool: evil });
    const zeroSum = summarizePayments([]);
    const bPool = buildSignedBundle(api, kp, {
      schemaVersion: "1.1.0",
      payments: [badPoolPay],
      summary: zeroSum
    });
    const resPool = await api.verifyAuditBundle({
      jsonBytes: bPool.jsonBytes,
      csvBytes: bPool.csvBytes,
      pdfBytes: bPool.pdfBytes,
      expectedPubkeyText: kp.pkHex
    });
    assert.equal(resPool.valid, false, `payment.pool=${evil} must fail`);
    assertUnpolluted(`pool:${evil}`);

    // 5. payment memo_status
    const badMemoPay = makePayment({ memo_status: evil });
    const bMemo = buildSignedBundle(api, kp, {
      schemaVersion: "1.1.0",
      payments: [badMemoPay]
    });
    const resMemo = await api.verifyAuditBundle({
      jsonBytes: bMemo.jsonBytes,
      csvBytes: bMemo.csvBytes,
      pdfBytes: bMemo.pdfBytes,
      expectedPubkeyText: kp.pkHex
    });
    assert.equal(resMemo.valid, false, `payment.memo_status=${evil} must fail`);
    assertUnpolluted(`memo_status:${evil}`);

    // 6. metadata.pool_coverage entry statuses (transparent, sapling, orchard, ironwood)
    for (const poolName of ["transparent", "sapling", "orchard", "ironwood"]) {
      const pc = {
        transparent: { status: "scanned", scanned_ranges: ["1..=110"] },
        sapling: { status: "scanned", scanned_ranges: ["1..=110"] },
        orchard: { status: "scanned", scanned_ranges: ["1..=110"] },
        ironwood: { status: "scanned", scanned_ranges: ["1..=110"] }
      };
      pc[poolName] = { status: evil, scanned_ranges: [] };
      const bPc = buildSignedBundle(api, kp, {
        schemaVersion: "1.1.0",
        metadataOverrides: { pool_coverage: pc },
        payments: []
      });
      const resPc = await api.verifyAuditBundle({
        jsonBytes: bPc.jsonBytes,
        csvBytes: bPc.csvBytes,
        pdfBytes: bPc.pdfBytes,
        expectedPubkeyText: kp.pkHex
      });
      assert.equal(resPc.valid, false, `pool_coverage.${poolName}.status=${evil} must fail`);
      assertUnpolluted(`pool_coverage.${poolName}:${evil}`);
    }

    // 7. Legacy CSV header column names (direct validator + full legacy verifyAuditBundle).
    const badHeaderCsv = new Uint8Array(Buffer.from(
      `${evil},network,block_height,txid,pool,output_index,amount_zat,amount_zec,detected,sender_identified,classification,limitations,memo_status\n`,
      "utf8"
    ));
    await assert.rejects(
      () => api.validateCsvHeaderAndRowsAsync(badHeaderCsv, false, 0, true),
      /unrecognized column header/
    );
    const bLegacyCsv = buildSignedBundle(api, kp, {
      schemaVersion: "1.0.0",
      metadataOverrides: {
        tool_version: "0.1.0",
        report_id: null,
        signing_key_fingerprint: null,
        min_confirmations_applied: null,
        scanned_ranges: [],
        unscanned_gaps: null,
        coverage_complete: null,
        end_block_hash: ""
      },
      methodology: {
        verification_scope: "legacy scope",
        cryptographic_integrity: "legacy integrity",
        data_completeness: "legacy completeness",
        shielded_pool_limitations: "legacy limitations",
        classification_definitions: []
      },
      payments: [],
      csvBytes: badHeaderCsv
    });
    const resLegacyCsv = await api.verifyAuditBundle({
      jsonBytes: bLegacyCsv.jsonBytes,
      csvBytes: badHeaderCsv,
      expectedPubkeyText: kp.pkHex
    });
    assert.equal(resLegacyCsv.valid, false, `legacy CSV header ${evil} must fail`);
    assert.ok(hasCheck(resLegacyCsv, "Companion CSV", "FAIL"));
    assertUnpolluted(`legacy_csv_header:${evil}`);
  }
});

test("issue10_rejects_tampered_summary_and_u64_overflow", async () => {
  const { api } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();
  const p = makePayment();
  const badSummary = summarizePayments([p]);
  badSummary.total.total_zat = 999999999n;
  badSummary.total.total_zec = formatZat(999999999n);

  const b = buildSignedBundle(api, kp, {
    schemaVersion: "1.1.0",
    payments: [p],
    summary: badSummary
  });
  const res = await api.verifyAuditBundle({
    jsonBytes: b.jsonBytes,
    csvBytes: b.csvBytes,
    pdfBytes: b.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(res.valid, false);
  assert.ok(hasCheck(res, "Payments & Summary", "FAIL"));

  // u64::MAX + 1 overflow in summary must fail schema range validation.
  const overflowJson = Buffer.from(b.jsonBytes).toString("utf8").replace(
    '"total_zat":999999999',
    '"total_zat":18446744073709551616'
  );
  const resOv = await api.verifyAuditBundle({
    jsonBytes: new Uint8Array(Buffer.from(overflowJson, "utf8")),
    csvBytes: b.csvBytes,
    pdfBytes: b.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resOv.valid, false);
  assert.ok(hasCheck(resOv, "JSON Structure & Schema", "FAIL"));
});

test("issue10_rejects_duplicate_payment_txid_pool_output_index", async () => {
  const { api } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();
  const p1 = makePayment({ txid: "ab".repeat(32), pool: "ironwood", output_index: 1 });
  const p2 = makePayment({ txid: "AB".repeat(32), pool: "ironwood", output_index: 1 });
  const b = buildSignedBundle(api, kp, {
    schemaVersion: "1.1.0",
    payments: [p1, p2]
  });
  const res = await api.verifyAuditBundle({
    jsonBytes: b.jsonBytes,
    csvBytes: b.csvBytes,
    pdfBytes: b.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(res.valid, false);
  assert.ok(res.checks.some((c) => c.status === "FAIL" && c.detail.includes("duplicate payment")));
});

test("issue10_rejects_malformed_txid_undetected_and_bad_amounts", async () => {
  const { api } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();

  const cases = [
    { label: "short txid", p: makePayment({ txid: "abcd" }) },
    { label: "non-hex txid", p: makePayment({ txid: "zz".repeat(32) }) },
    { label: "detected false", p: makePayment({ detected: false }) },
    { label: "zero amount", p: makePayment({ amount_zat: 0, amount_zec: formatZat(0) }) },
    { label: "above 21M ZEC", p: makePayment({ amount_zat: 2100000000000001n, amount_zec: formatZat(2100000000000001n) }) },
    { label: "wrong amount_zec format", p: makePayment({ amount_zat: 100000000, amount_zec: "1.0" }) },
    { label: "network mismatch", p: makePayment({ network: "mainnet" }) }
  ];

  for (const tc of cases) {
    const b = buildSignedBundle(api, kp, {
      schemaVersion: "1.1.0",
      payments: [tc.p]
    });
    const res = await api.verifyAuditBundle({
      jsonBytes: b.jsonBytes,
      csvBytes: b.csvBytes,
      pdfBytes: b.pdfBytes,
      expectedPubkeyText: kp.pkHex
    });
    assert.equal(res.valid, false, `${tc.label} must fail`);
    assert.ok(hasCheck(res, "Payments & Summary", "FAIL"), `${tc.label} should fail payments check`);
  }
});

test("issue10_rejects_out_of_coverage_and_in_gap_heights", async () => {
  const { api } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();
  const metaGap = {
    start_height: 10,
    end_height: 100,
    scanned_ranges: ["10..=40", "60..=100"],
    unscanned_gaps: ["41..=59"],
    coverage_complete: false,
    scanned_height_range: "10..=40, 60..=100 (GAPS: 41..=59)",
    pool_coverage: {
      transparent: { status: "scanned", scanned_ranges: ["10..=40", "60..=100"] },
      sapling: { status: "scanned", scanned_ranges: ["10..=40", "60..=100"] },
      orchard: { status: "scanned", scanned_ranges: ["10..=40", "60..=100"] },
      ironwood: { status: "scanned", scanned_ranges: ["10..=40", "60..=100"] }
    }
  };
  const inGap = makePayment({ block_height: 50, confirmations: 51 });
  const bGap = buildSignedBundle(api, kp, {
    schemaVersion: "1.1.0",
    metadataOverrides: metaGap,
    payments: [inGap]
  });
  const resGap = await api.verifyAuditBundle({
    jsonBytes: bGap.jsonBytes,
    csvBytes: bGap.csvBytes,
    pdfBytes: bGap.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resGap.valid, false);
  assert.ok(resGap.checks.some((c) => c.status === "FAIL" && c.detail.includes("outside scanned coverage")));

  const beforeStart = makePayment({ block_height: 5, confirmations: 96 });
  const bBefore = buildSignedBundle(api, kp, {
    schemaVersion: "1.1.0",
    metadataOverrides: metaGap,
    payments: [beforeStart]
  });
  const resBefore = await api.verifyAuditBundle({
    jsonBytes: bBefore.jsonBytes,
    csvBytes: bBefore.csvBytes,
    pdfBytes: bBefore.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resBefore.valid, false);
  assert.ok(resBefore.checks.some((c) => c.status === "FAIL" && c.detail.includes("outside scanned coverage")));
});

test("issue10_rejects_malformed_inverted_unmerged_scanned_ranges_and_bad_network", async () => {
  const { api } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();

  const badMetas = [
    { start_height: 200, end_height: 100, scanned_ranges: ["200..=100"], scanned_height_range: "200..=100" },
    { start_height: 1, end_height: 110, scanned_ranges: ["1..=50", "51..=110"], scanned_height_range: "1..=50, 51..=110" },
    { start_height: 1, end_height: 110, scanned_ranges: ["01..=110"], scanned_height_range: "01..=110" },
    { start_height: 1, end_height: 110, scanned_ranges: ["1..=110"], coverage_complete: false },
    { network: "devnet" },
    { tool_version: "0.0.1" },
    { tool_version: "0.01.0" },
    { tool_version: "0.1.3" }
  ];

  for (const ov of badMetas) {
    const b = buildSignedBundle(api, kp, {
      schemaVersion: "1.0.0",
      metadataOverrides: ov,
      payments: []
    });
    const res = await api.verifyAuditBundle({
      jsonBytes: b.jsonBytes,
      csvBytes: b.csvBytes,
      expectedPubkeyText: kp.pkHex
    });
    assert.equal(res.valid, false, `bad metadata ${JSON.stringify(ov)} must fail`);
  }
});

test("issue10_rejects_contradictory_methodology_and_accepts_v02_1_0_0", async () => {
  const { api } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();

  const badMeth = makeMethodology("1.1.0", []);
  badMeth.data_completeness = "Tampered completeness claim.";
  const bBad = buildSignedBundle(api, kp, {
    schemaVersion: "1.1.0",
    methodology: badMeth,
    payments: []
  });
  const resBad = await api.verifyAuditBundle({
    jsonBytes: bBad.jsonBytes,
    csvBytes: bBad.csvBytes,
    pdfBytes: bBad.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resBad.valid, false);
  assert.ok(hasCheck(resBad, "Methodology & Limitations", "FAIL"));

  // Released v0.2.x schema 1.0.0 report using v0_2_data_completeness must verify.
  const v02Meth = makeMethodology("1.0.0", []);
  v02Meth.data_completeness = makeV02DataCompleteness([]);
  const bV02 = buildSignedBundle(api, kp, {
    schemaVersion: "1.0.0",
    metadataOverrides: { tool_version: "0.2.4" },
    methodology: v02Meth,
    payments: []
  });
  const resV02 = await api.verifyAuditBundle({
    jsonBytes: bV02.jsonBytes,
    csvBytes: bV02.csvBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resV02.valid, true);
  assert.equal(resV02.isLegacy, false);
});

test("issue10_rejects_confirmations_mismatch_and_below_min_confirmations", async () => {
  const { api } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();

  const bWrongConf = buildSignedBundle(api, kp, {
    schemaVersion: "1.1.0",
    payments: [makePayment({ block_height: 108, confirmations: 99 })]
  });
  const resWrongConf = await api.verifyAuditBundle({
    jsonBytes: bWrongConf.jsonBytes,
    csvBytes: bWrongConf.csvBytes,
    pdfBytes: bWrongConf.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resWrongConf.valid, false);
  assert.ok(resWrongConf.checks.some((c) => c.status === "FAIL" && c.detail.includes("claims 99 confirmations")));

  const bBelowMin = buildSignedBundle(api, kp, {
    schemaVersion: "1.1.0",
    metadataOverrides: { min_confirmations_applied: 5 },
    payments: [makePayment({ block_height: 108, confirmations: 3 })]
  });
  const resBelowMin = await api.verifyAuditBundle({
    jsonBytes: bBelowMin.jsonBytes,
    csvBytes: bBelowMin.csvBytes,
    pdfBytes: bBelowMin.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resBelowMin.valid, false);
  assert.ok(resBelowMin.checks.some((c) => c.status === "FAIL" && c.detail.includes("below min_confirmations_applied")));

  const bZeroMin = buildSignedBundle(api, kp, {
    schemaVersion: "1.1.0",
    metadataOverrides: { min_confirmations_applied: 0 },
    payments: []
  });
  const resZeroMin = await api.verifyAuditBundle({
    jsonBytes: bZeroMin.jsonBytes,
    csvBytes: bZeroMin.csvBytes,
    pdfBytes: bZeroMin.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resZeroMin.valid, false);
  assert.ok(hasCheck(resZeroMin, "Required Modern Metadata", "FAIL"));
});

test("issue10_rejects_legacy_downgrades_and_distinguishes_v01x_legacy_acceptance", async () => {
  const { api } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();

  // Modern report with deleted required fields must be rejected.
  const bDowngrade = buildSignedBundle(api, kp, {
    schemaVersion: "1.0.0",
    metadataOverrides: {
      tool_version: "0.2.7",
      report_id: null,
      signing_key_fingerprint: null,
      min_confirmations_applied: null
    },
    payments: [makePayment({ confirmations: null, verification_status: null, risk_assessment: null })]
  });
  const resDowngrade = await api.verifyAuditBundle({
    jsonBytes: bDowngrade.jsonBytes,
    csvBytes: bDowngrade.csvBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resDowngrade.valid, false);
  assert.ok(hasCheck(resDowngrade, "Required Modern Metadata", "FAIL"));

  // Genuine legacy v0.1.0 schema 1.0.0 report is accepted with visible legacy warning and exemptions.
  const legacyPay = makePayment({ confirmations: null, verification_status: null, risk_assessment: null });
  const legacyCsv = makeLegacyCsvBytes([legacyPay], false);
  const bLegacy = buildSignedBundle(api, kp, {
    schemaVersion: "1.0.0",
    metadataOverrides: {
      tool_version: "0.1.0",
      report_id: null,
      signing_key_fingerprint: null,
      min_confirmations_applied: null,
      scanned_ranges: [],
      unscanned_gaps: null,
      coverage_complete: null,
      end_block_hash: ""
    },
    methodology: {
      verification_scope: "legacy scope",
      cryptographic_integrity: "legacy integrity",
      data_completeness: "legacy completeness",
      shielded_pool_limitations: "legacy limitations",
      classification_definitions: []
    },
    payments: [legacyPay],
    csvBytes: legacyCsv
  });
  const resLegacy = await api.verifyAuditBundle({
    jsonBytes: bLegacy.jsonBytes,
    csvBytes: bLegacy.csvBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resLegacy.valid, true);
  assert.equal(resLegacy.isLegacy, true);
  assert.equal(resLegacy.statusLevel, "warn");
  assert.match(resLegacy.statusTitle, /Legacy v0\.1\.0 Compatibility/);
  assert.ok(resLegacy.legacyExemptions.includes("missing_scanned_ranges"));
  assert.ok(resLegacy.legacyExemptions.includes("missing_report_id"));
  assert.ok(resLegacy.legacyExemptions.includes("legacy_csv_column_layout"));
  assert.ok(resLegacy.warnings.some((w) => w.includes("LEGACY v0.1.0 COMPATIBILITY MODE")));
});

test("issue10_enforces_pool_coverage_and_missing_prev_hash_override_consistency", async () => {
  const { api } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();

  // Contradictory pool_coverage: status='partial' covering the entire range.
  const bBadPc = buildSignedBundle(api, kp, {
    schemaVersion: "1.1.0",
    metadataOverrides: {
      pool_coverage: {
        transparent: { status: "partial", scanned_ranges: ["1..=110"] },
        sapling: { status: "scanned", scanned_ranges: ["1..=110"] },
        orchard: { status: "scanned", scanned_ranges: ["1..=110"] },
        ironwood: { status: "scanned", scanned_ranges: ["1..=110"] }
      }
    },
    payments: []
  });
  const resBadPc = await api.verifyAuditBundle({
    jsonBytes: bBadPc.jsonBytes,
    csvBytes: bBadPc.csvBytes,
    pdfBytes: bBadPc.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resBadPc.valid, false);
  assert.ok(hasCheck(resBadPc, "Pool Coverage Consistency", "FAIL"));

  // Contradictory missing_prev_hash_override: affected_scan_runs > total_scan_runs.
  const bBadOv = buildSignedBundle(api, kp, {
    schemaVersion: "1.1.0",
    metadataOverrides: {
      total_scan_runs: 1,
      missing_prev_hash_override: {
        used: true,
        affected_scan_runs: 2,
        missing_prev_hash_blocks: 3
      }
    },
    payments: []
  });
  const resBadOv = await api.verifyAuditBundle({
    jsonBytes: bBadOv.jsonBytes,
    csvBytes: bBadOv.csvBytes,
    pdfBytes: bBadOv.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resBadOv.valid, false);
  assert.ok(hasCheck(resBadOv, "Missing prev_hash Override", "FAIL"));
});

test("issue10_enforces_memo_policy_and_csv_semantic_parity", async () => {
  const { api } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();

  // Secret memo present when memos_included=false must fail WITHOUT echoing secret memo text.
  const secretMemo = "TOP-SECRET-DONOR-NOTE-12345";
  const badMemoPay = makePayment({ memo_status: "text", memo: secretMemo });
  const bMemo = buildSignedBundle(api, kp, {
    schemaVersion: "1.1.0",
    metadataOverrides: { memos_included: false },
    payments: [badMemoPay]
  });
  const resMemo = await api.verifyAuditBundle({
    jsonBytes: bMemo.jsonBytes,
    csvBytes: bMemo.csvBytes,
    pdfBytes: bMemo.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resMemo.valid, false);
  const allDetails = resMemo.checks.map((c) => c.detail).join("\n");
  assert.equal(allDetails.includes(secretMemo), false, "memo plaintext must never appear in check details");

  // Tampered CSV bytes matching signed csv_sha256 must fail modern semantic byte check.
  const p = makePayment();
  const wrongCsv = new Uint8Array(Buffer.from("network,block_height,confirmations,txid,pool,output_index,amount_zat,amount_zec,detected,sender_identified,verification_status,risk_assessment,classification,limitations,memo_status\n", "utf8"));
  const bCsv = buildSignedBundle(api, kp, {
    schemaVersion: "1.1.0",
    payments: [p],
    csvBytes: wrongCsv
  });
  const resCsv = await api.verifyAuditBundle({
    jsonBytes: bCsv.jsonBytes,
    csvBytes: wrongCsv,
    pdfBytes: bCsv.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resCsv.valid, false);
  assert.ok(hasCheck(resCsv, "Companion CSV", "FAIL"));

  // Under JSON-only on schema 1.1.0, mismatched bundle_manifest.payload.csv_bytes must still fail.
  const bCsvLen = buildSignedBundle(api, kp, {
    schemaVersion: "1.1.0",
    payments: [p],
    manifestCsvBytes: 99999
  });
  const resCsvLen = await api.verifyAuditBundle({
    jsonBytes: bCsvLen.jsonBytes,
    jsonOnly: true,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resCsvLen.valid, false);
  assert.ok(hasCheck(resCsvLen, "Companion CSV", "FAIL"));
});

test("issue10_rejects_empty_csv_sha256_and_never_pins_json_only_verdict", async () => {
  const { api } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();

  // Empty csv_sha256 without JSON-only must fail closed.
  const bEmpty = buildSignedBundle(api, kp, {
    schemaVersion: "1.0.0",
    csvSha256: ""
  });
  const resEmpty = await api.verifyAuditBundle({
    jsonBytes: bEmpty.jsonBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resEmpty.valid, false);
  assert.ok(hasCheck(resEmpty, "Companion CSV", "FAIL"));

  // JSON-only with valid report and matching expected key MUST NEVER emit a pinned verdict!
  const bValid = buildSignedBundle(api, kp, { schemaVersion: "1.1.0" });
  const resJsonOnly = await api.verifyAuditBundle({
    jsonBytes: bValid.jsonBytes,
    jsonOnly: true,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resJsonOnly.valid, true);
  assert.equal(resJsonOnly.csvVerified, false);
  assert.equal(resJsonOnly.statusLevel, "warn");
  assert.equal(resJsonOnly.statusCode, "PARTIAL_JSON_ONLY_KEY_MATCH");
  assert.doesNotMatch(resJsonOnly.statusCode, /PINNED/i);
  assert.doesNotMatch(resJsonOnly.statusTitle, /pinned/i);
  assert.ok(hasCheck(resJsonOnly, "Companion CSV", "SKIPPED"));

  // Symmetric warning: selecting CSV (and PDF) while JSON-only is enabled must emit explicit WARN rows.
  const tamperedCsv = new Uint8Array(Buffer.from("tampered,csv\n", "utf8"));
  const tamperedPdf = new Uint8Array(Buffer.from("%PDF-tampered", "ascii"));
  const resCsvIgnored = await api.verifyAuditBundle({
    jsonBytes: bValid.jsonBytes,
    csvBytes: tamperedCsv,
    pdfBytes: tamperedPdf,
    jsonOnly: true,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resCsvIgnored.valid, true);
  assert.equal(resCsvIgnored.csvVerified, false);
  assert.equal(resCsvIgnored.pdfVerified, false);
  assert.equal(resCsvIgnored.statusCode, "PARTIAL_JSON_ONLY_KEY_MATCH");
  const csvWarnCheck = resCsvIgnored.checks.find((c) => c.name.includes("Companion CSV"));
  assert.ok(csvWarnCheck && csvWarnCheck.status === "WARN", "selected CSV under json-only must emit WARN check");
  assert.match(csvWarnCheck.detail, /ignored and NOT verified/i);
  const pdfWarnCheck = resCsvIgnored.checks.find((c) => c.name.includes("Companion PDF"));
  assert.ok(pdfWarnCheck && pdfWarnCheck.status === "WARN", "selected PDF under json-only must emit WARN check");
  assert.ok(resCsvIgnored.warnings.some((w) => w.includes("audit_report.csv") && w.includes("ignored")));

  // Symmetric warning on empty csv_sha256 + json-only when a CSV file is selected.
  const resEmptyIgnored = await api.verifyAuditBundle({
    jsonBytes: bEmpty.jsonBytes,
    csvBytes: tamperedCsv,
    jsonOnly: true,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resEmptyIgnored.valid, true);
  const emptyCsvWarn = resEmptyIgnored.checks.find((c) => c.name.includes("Companion CSV"));
  assert.ok(emptyCsvWarn && emptyCsvWarn.status === "WARN", "selected CSV with empty csv_sha256 under json-only must emit WARN");
  assert.match(emptyCsvWarn.detail, /ignored and NOT verified/i);
});

test("issue10_golden_transplanted_and_tampered_bundle_manifest", async () => {
  const { api } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();

  const b1 = buildSignedBundle(api, kp, {
    schemaVersion: "1.1.0",
    metadataOverrides: { report_id: "zecaudit-00000000-0000-4000-8000-0000000000a1" }
  });
  const b2 = buildSignedBundle(api, kp, {
    schemaVersion: "1.1.0",
    metadataOverrides: { report_id: "zecaudit-00000000-0000-4000-8000-0000000000b2" },
    payments: [makePayment({ txid: "dd".repeat(32), block_height: 109, confirmations: 2 })]
  });

  // 1. Tampered pdf_bytes in bundle_manifest.payload -> INVALID.
  const rawPdfBytesTamper = Buffer.from(b1.jsonBytes).toString("utf8").replace(
    `"pdf_bytes":${b1.pdfBytes.length}`,
    `"pdf_bytes":${b1.pdfBytes.length + 1}`
  );
  assert.notEqual(rawPdfBytesTamper, Buffer.from(b1.jsonBytes).toString("utf8"));
  const resPdfBytes = await api.verifyAuditBundle({
    jsonBytes: new Uint8Array(Buffer.from(rawPdfBytesTamper, "utf8")),
    csvBytes: b1.csvBytes,
    pdfBytes: b1.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resPdfBytes.valid, false);
  assert.equal(resPdfBytes.statusCode, "INVALID");
  assert.ok(hasCheck(resPdfBytes, "Bundle Manifest", "FAIL"));

  // 2. Tampered csv_bytes in bundle_manifest.payload -> INVALID.
  const rawCsvBytesTamper = Buffer.from(b1.jsonBytes).toString("utf8").replace(
    `"csv_bytes":${b1.csvBytes.length}`,
    `"csv_bytes":${b1.csvBytes.length + 1}`
  );
  assert.notEqual(rawCsvBytesTamper, Buffer.from(b1.jsonBytes).toString("utf8"));
  const resCsvBytes = await api.verifyAuditBundle({
    jsonBytes: new Uint8Array(Buffer.from(rawCsvBytesTamper, "utf8")),
    csvBytes: b1.csvBytes,
    pdfBytes: b1.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resCsvBytes.valid, false);
  assert.equal(resCsvBytes.statusCode, "INVALID");
  assert.ok(hasCheck(resCsvBytes, "Bundle Manifest", "FAIL"));

  // 3. Tampered bundle_manifest.signature.signature_hex -> INVALID.
  const obj1 = JSON.parse(Buffer.from(b1.jsonBytes).toString("utf8"));
  const origManifestSig = obj1.bundle_manifest.signature.signature_hex;
  const flippedChar = origManifestSig[0] === "0" ? "1" : "0";
  obj1.bundle_manifest.signature.signature_hex = flippedChar + origManifestSig.slice(1);
  const resSigTamper = await api.verifyAuditBundle({
    jsonBytes: new Uint8Array(Buffer.from(JSON.stringify(obj1), "utf8")),
    csvBytes: b1.csvBytes,
    pdfBytes: b1.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resSigTamper.valid, false);
  assert.equal(resSigTamper.statusCode, "INVALID");
  assert.ok(hasCheck(resSigTamper, "Bundle Manifest", "FAIL"));

  // 4. Valid bundle_manifest transplanted from b2 (same signing key!) onto b1 -> INVALID.
  const obj1Transplant = JSON.parse(Buffer.from(b1.jsonBytes).toString("utf8"));
  const obj2 = JSON.parse(Buffer.from(b2.jsonBytes).toString("utf8"));
  obj1Transplant.bundle_manifest = obj2.bundle_manifest;
  const transplantBytes = new Uint8Array(Buffer.from(JSON.stringify(obj1Transplant), "utf8"));

  const resTransplant1 = await api.verifyAuditBundle({
    jsonBytes: transplantBytes,
    csvBytes: b1.csvBytes,
    pdfBytes: b1.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resTransplant1.valid, false);
  assert.equal(resTransplant1.statusCode, "INVALID");
  assert.ok(hasCheck(resTransplant1, "Bundle Manifest", "FAIL"));

  const resTransplant2 = await api.verifyAuditBundle({
    jsonBytes: transplantBytes,
    csvBytes: b2.csvBytes,
    pdfBytes: b2.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resTransplant2.valid, false);
  assert.equal(resTransplant2.statusCode, "INVALID");
  assert.ok(hasCheck(resTransplant2, "Bundle Manifest", "FAIL"));
});

test("issue10_golden_single_byte_pdf_tamper", async () => {
  const { api } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();
  const b = buildSignedBundle(api, kp, { schemaVersion: "1.1.0" });

  // Baseline passes cleanly.
  const ok = await api.verifyAuditBundle({
    jsonBytes: b.jsonBytes,
    csvBytes: b.csvBytes,
    pdfBytes: b.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(ok.valid, true);
  assert.equal(ok.statusCode, "VALID_PINNED");
  assert.equal(ok.pdfVerified, true);

  // Flip a single byte in audit_report.pdf while JSON and CSV remain intact.
  const tamperedPdf = b.pdfBytes.slice();
  tamperedPdf[Math.floor(tamperedPdf.length / 2)] ^= 0x01;
  const res = await api.verifyAuditBundle({
    jsonBytes: b.jsonBytes,
    csvBytes: b.csvBytes,
    pdfBytes: tamperedPdf,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(res.valid, false);
  assert.equal(res.statusCode, "INVALID");
  assert.equal(res.pdfVerified, false);
  assert.ok(hasCheck(res, "Companion PDF SHA-256", "FAIL"));
  assert.ok(hasCheck(res, "Companion CSV", "PASS"));
});

test("issue10_golden_1_1_0_missing_pdf_warning_badge", async () => {
  const { api, byId } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();
  const b = buildSignedBundle(api, kp, { schemaVersion: "1.1.0" });

  const pinned = await api.verifyAuditBundle({
    jsonBytes: b.jsonBytes,
    csvBytes: b.csvBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(pinned.valid, true);
  assert.equal(pinned.csvVerified, true);
  assert.equal(pinned.pdfVerified, false);
  assert.equal(pinned.statusCode, "VALID_PINNED_PDF_UNVERIFIED");
  assert.equal(pinned.statusLevel, "warn");
  assert.match(pinned.statusTitle, /PDF NOT VERIFIED/);
  assert.ok(hasCheck(pinned, "Companion PDF SHA-256", "WARN"));

  await api.renderResults(pinned);
  const banner = byId.get("verdict-banner");
  assert.equal(banner.classList.contains("warn"), true);
  assert.match(banner.textContent, /PDF NOT VERIFIED/);

  const unpinned = await api.verifyAuditBundle({
    jsonBytes: b.jsonBytes,
    csvBytes: b.csvBytes
  });
  assert.equal(unpinned.valid, true);
  assert.equal(unpinned.csvVerified, true);
  assert.equal(unpinned.pdfVerified, false);
  assert.equal(unpinned.statusCode, "VALID_UNPINNED_PDF_UNVERIFIED");
  assert.equal(unpinned.statusLevel, "warn");
  assert.match(unpinned.statusTitle, /PDF NOT VERIFIED/);
  assert.ok(hasCheck(unpinned, "Companion PDF SHA-256", "WARN"));
});

test("issue10_golden_legacy_1_0_0_with_present_uncovered_pdf_warning", async () => {
  const { api, byId } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();
  const b100 = buildSignedBundle(api, kp, { schemaVersion: "1.0.0" });
  const suppliedPdf = new Uint8Array(Buffer.from("%PDF-1.4\n% uncovered pdf\n%%EOF\n", "ascii"));

  // Modern schema 1.0.0 WITH supplied PDF must WARN with PDF_NOT_COVERED, never INVALID.
  const pinned100 = await api.verifyAuditBundle({
    jsonBytes: b100.jsonBytes,
    csvBytes: b100.csvBytes,
    pdfBytes: suppliedPdf,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(pinned100.valid, true);
  assert.equal(pinned100.csvVerified, true);
  assert.equal(pinned100.pdfVerified, false);
  assert.equal(pinned100.statusCode, "VALID_PINNED_PDF_NOT_COVERED");
  assert.equal(pinned100.statusLevel, "warn");
  assert.match(pinned100.statusTitle, /PDF NOT COVERED BY SCHEMA 1\.0\.0/);
  const pdfCheck100 = pinned100.checks.find((c) => c.name.includes("Companion PDF SHA-256"));
  assert.ok(pdfCheck100 && pdfCheck100.status === "WARN");
  assert.match(pdfCheck100.detail, /schema 1\.0\.0 has no bundle_manifest/i);
  assert.match(pdfCheck100.detail, /NOT cryptographically verified/i);

  await api.renderResults(pinned100);
  assert.equal(byId.get("verdict-banner").classList.contains("warn"), true);
  assert.match(byId.get("verdict-banner").textContent, /PDF NOT COVERED BY SCHEMA 1\.0\.0/);

  const unpinned100 = await api.verifyAuditBundle({
    jsonBytes: b100.jsonBytes,
    csvBytes: b100.csvBytes,
    pdfBytes: suppliedPdf
  });
  assert.equal(unpinned100.valid, true);
  assert.equal(unpinned100.statusCode, "VALID_UNPINNED_PDF_NOT_COVERED");
  assert.equal(unpinned100.statusLevel, "warn");
  assert.match(unpinned100.statusTitle, /PDF NOT COVERED BY SCHEMA 1\.0\.0/);

  // Legacy v0.1.0 (schema 1.0.0) WITH supplied PDF must also WARN, never INVALID.
  const legacyPay = makePayment({ confirmations: null, verification_status: null, risk_assessment: null });
  const legacyCsv = makeLegacyCsvBytes([legacyPay], false);
  const bLegacy = buildSignedBundle(api, kp, {
    schemaVersion: "1.0.0",
    metadataOverrides: {
      tool_version: "0.1.0",
      report_id: null,
      signing_key_fingerprint: null,
      min_confirmations_applied: null,
      scanned_ranges: [],
      unscanned_gaps: null,
      coverage_complete: null,
      end_block_hash: ""
    },
    methodology: {
      verification_scope: "legacy scope",
      cryptographic_integrity: "legacy integrity",
      data_completeness: "legacy completeness",
      shielded_pool_limitations: "legacy limitations",
      classification_definitions: []
    },
    payments: [legacyPay],
    csvBytes: legacyCsv
  });
  const resLegacy = await api.verifyAuditBundle({
    jsonBytes: bLegacy.jsonBytes,
    csvBytes: bLegacy.csvBytes,
    pdfBytes: suppliedPdf,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resLegacy.valid, true);
  assert.equal(resLegacy.isLegacy, true);
  assert.equal(resLegacy.pdfVerified, false);
  assert.equal(resLegacy.statusCode, "VALID_PINNED_PDF_NOT_COVERED");
  assert.equal(resLegacy.statusLevel, "warn");
  assert.match(resLegacy.statusTitle, /PDF NOT COVERED BY SCHEMA 1\.0\.0/);
  assert.match(resLegacy.statusTitle, /Legacy v0\.1\.0 Compatibility/);
  assert.ok(hasCheck(resLegacy, "Companion PDF SHA-256", "WARN"));
});

test("issue10_legacy_csv_rejects_kelvin_sign_bom_and_unicode_whitespace", async () => {
  const { api } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();

  function buildLegacyWithCsv(csvBytes) {
    const legacyPay = makePayment({ confirmations: null, verification_status: null, risk_assessment: null });
    return buildSignedBundle(api, kp, {
      schemaVersion: "1.0.0",
      metadataOverrides: {
        tool_version: "0.1.0",
        report_id: null,
        signing_key_fingerprint: null,
        min_confirmations_applied: null,
        scanned_ranges: [],
        unscanned_gaps: null,
        coverage_complete: null,
        end_block_hash: ""
      },
      methodology: {
        verification_scope: "legacy scope",
        cryptographic_integrity: "legacy integrity",
        data_completeness: "legacy completeness",
        shielded_pool_limitations: "legacy limitations",
        classification_definitions: []
      },
      payments: [legacyPay],
      csvBytes
    });
  }

  const basePay = makePayment({ confirmations: null, verification_status: null, risk_assessment: null });
  const baseRow = [
    basePay.network, String(basePay.block_height), basePay.txid, basePay.pool, String(basePay.output_index),
    String(basePay.amount_zat), basePay.amount_zec, String(basePay.detected), String(basePay.sender_identified),
    basePay.classification, basePay.limitations, basePay.memo_status
  ].map(encodeCsvField).join(",");

  const baseHeaderCols = [
    "network", "block_height", "txid", "pool", "output_index",
    "amount_zat", "amount_zec", "detected", "sender_identified",
    "classification", "limitations", "memo_status"
  ];

  // 1. Kelvin sign U+212A in header ('networ\u212A') must NOT fold to 'k'.
  const kelvinCols = baseHeaderCols.slice();
  kelvinCols[0] = "networ\u212A";
  const kelvinCsv = new Uint8Array(Buffer.from(kelvinCols.join(",") + "\n" + baseRow + "\n", "utf8"));
  const bKelvin = buildLegacyWithCsv(kelvinCsv);
  const resKelvin = await api.verifyAuditBundle({
    jsonBytes: bKelvin.jsonBytes,
    csvBytes: kelvinCsv,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resKelvin.valid, false, "Kelvin-sign legacy CSV header must be rejected");
  assert.ok(hasCheck(resKelvin, "Companion CSV", "FAIL"));

  // 2. UTF-8 BOM prefix (0xEF 0xBB 0xBF) on legacy CSV header must NOT be stripped.
  const bomCsv = new Uint8Array(Buffer.from("\uFEFF" + baseHeaderCols.join(",") + "\n" + baseRow + "\n", "utf8"));
  assert.equal(bomCsv[0], 0xef);
  assert.equal(bomCsv[1], 0xbb);
  assert.equal(bomCsv[2], 0xbf);
  const bBom = buildLegacyWithCsv(bomCsv);
  const resBom = await api.verifyAuditBundle({
    jsonBytes: bBom.jsonBytes,
    csvBytes: bomCsv,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resBom.valid, false, "BOM-prefixed legacy CSV header must be rejected");
  assert.ok(hasCheck(resBom, "Companion CSV", "FAIL"));

  // 3. Non-ASCII whitespace (NBSP U+00A0, EN QUAD U+2000) in header or memo_status must be rejected.
  const nbspCols = baseHeaderCols.slice();
  nbspCols[3] = "\u00A0pool";
  const nbspCsv = new Uint8Array(Buffer.from(nbspCols.join(",") + "\n" + baseRow + "\n", "utf8"));
  await assert.rejects(() => api.validateCsvHeaderAndRowsAsync(nbspCsv, false, 1, true), /unrecognized column header/);

  const enQuadCols = baseHeaderCols.slice();
  enQuadCols[3] = "\u2000pool";
  const enQuadCsv = new Uint8Array(Buffer.from(enQuadCols.join(",") + "\n" + baseRow + "\n", "utf8"));
  await assert.rejects(() => api.validateCsvHeaderAndRowsAsync(enQuadCsv, false, 1, true), /unrecognized column header/);

  const bomStatusRow = baseRow.replace(/,empty$/, ",\uFEFFempty");
  const bomStatusCsv = new Uint8Array(Buffer.from(baseHeaderCols.join(",") + "\n" + bomStatusRow + "\n", "utf8"));
  await assert.rejects(() => api.validateCsvHeaderAndRowsAsync(bomStatusCsv, false, 1, true), /unknown memo_status/);

  const nbspStatusRow = baseRow.replace(/,empty$/, ",\u00A0empty");
  const nbspStatusCsv = new Uint8Array(Buffer.from(baseHeaderCols.join(",") + "\n" + nbspStatusRow + "\n", "utf8"));
  await assert.rejects(() => api.validateCsvHeaderAndRowsAsync(nbspStatusCsv, false, 1, true), /unknown memo_status/);

  // 4. ASCII uppercase + ASCII spaces in legacy header remain accepted.
  const asciiCols = baseHeaderCols.map((c) => ` ${c.toUpperCase()} `);
  const asciiCsv = new Uint8Array(Buffer.from(asciiCols.join(",") + "\n" + baseRow + "\n", "utf8"));
  const bAscii = buildLegacyWithCsv(asciiCsv);
  const resAscii = await api.verifyAuditBundle({
    jsonBytes: bAscii.jsonBytes,
    csvBytes: asciiCsv,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resAscii.valid, true, "ASCII-cased and ASCII-padded legacy CSV header must be accepted");

  // 5. UTF-8 BOM-prefixed JSON must also be rejected (ignoreBOM: true).
  const okBundle = buildSignedBundle(api, kp, { schemaVersion: "1.1.0" });
  const bomPrefix = new Uint8Array([0xef, 0xbb, 0xbf]);
  const bomJson = new Uint8Array(bomPrefix.length + okBundle.jsonBytes.length);
  bomJson.set(bomPrefix, 0);
  bomJson.set(okBundle.jsonBytes, bomPrefix.length);
  const resBomJson = await api.verifyAuditBundle({
    jsonBytes: bomJson,
    csvBytes: okBundle.csvBytes,
    pdfBytes: okBundle.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resBomJson.valid, false, "UTF-8 BOM-prefixed JSON must be rejected");
  assert.ok(hasCheck(resBomJson, "JSON Structure & Schema", "FAIL"));
});

test("issue10_verified_payment_entries_heading_hidden_until_valid", async () => {
  const { api, byId } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();

  // 1. Initial static HTML keeps section-payments hidden and heading empty.
  assert.match(VERIFIER_HTML, /id="section-payments"[^>]*class="[^"]*hidden|class="[^"]*hidden[^"]*"[^>]*id="section-payments"/);
  assert.match(VERIFIER_HTML, /<h2 id="payments-heading"><\/h2>/);

  // 2. Rendering an INVALID result keeps section-payments hidden and heading empty.
  const bBad = buildSignedBundle(api, kp, {
    schemaVersion: "1.1.0",
    payments: [makePayment({ txid: "invalid" })]
  });
  const resBad = await api.verifyAuditBundle({
    jsonBytes: bBad.jsonBytes,
    csvBytes: bBad.csvBytes,
    pdfBytes: bBad.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resBad.valid, false);
  await api.renderResults(resBad);
  assert.equal(byId.get("section-payments").classList.contains("hidden"), true);
  assert.equal(byId.get("payments-heading").textContent, "");

  // 3. Rendering a VALID result reveals heading "6. Verified Payment Entries".
  const bOk = buildSignedBundle(api, kp, { schemaVersion: "1.1.0" });
  const resOk = await api.verifyAuditBundle({
    jsonBytes: bOk.jsonBytes,
    csvBytes: bOk.csvBytes,
    pdfBytes: bOk.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resOk.valid, true);
  await api.renderResults(resOk);
  assert.equal(byId.get("section-payments").classList.contains("hidden"), false);
  assert.equal(byId.get("payments-heading").textContent, "6. Verified Payment Entries");
});

test("issue18_enforces_input_bounds_size_depth_and_payment_count", async () => {
  const { api, byId } = loadVerifierSandbox();

  // 1. Max JSON depth exceeded.
  const deep = "[".repeat(api.MAX_JSON_DEPTH + 1) + "]".repeat(api.MAX_JSON_DEPTH + 1);
  const resDeep = await api.verifyAuditBundle({
    jsonBytes: new Uint8Array(Buffer.from(deep, "utf8"))
  });
  assert.equal(resDeep.valid, false);
  assert.ok(resDeep.checks[0].detail.includes("nesting depth"));

  // 2. Generic array bound (MAX_JSON_ARRAY_ELEMENTS) is wider than MAX_PAYMENT_COUNT.
  const abovePayCount = "[" + "0,".repeat(api.MAX_PAYMENT_COUNT) + "0]";
  const parsedGeneric = await api.parseStrictJsonAsync(abovePayCount);
  assert.equal(parsedGeneric.length, api.MAX_PAYMENT_COUNT + 1);

  const tooManyGeneric = "[" + "0,".repeat(api.MAX_JSON_ARRAY_ELEMENTS) + "0]";
  const resMany = await api.verifyAuditBundle({
    jsonBytes: new Uint8Array(Buffer.from(tooManyGeneric, "utf8"))
  });
  assert.equal(resMany.valid, false);
  assert.ok(resMany.checks[0].detail.includes("JSON array length exceeds maximum allowed limit"));

  // 3. MAX_PAYMENT_COUNT is enforced specifically on payments.
  const kp = generateEd25519Keypair();
  const base = buildSignedBundle(api, kp, { schemaVersion: "1.1.0", payments: [] });
  const paymentsStr = "[" + "null,".repeat(api.MAX_PAYMENT_COUNT) + "null]";
  const tooManyPaymentsJson = Buffer.from(base.jsonBytes).toString("utf8").replace(
    '"payments":[]',
    `"payments":${paymentsStr}`
  );
  const resManyPay = await api.verifyAuditBundle({
    jsonBytes: new Uint8Array(Buffer.from(tooManyPaymentsJson, "utf8"))
  });
  assert.equal(resManyPay.valid, false);
  assert.ok(resManyPay.checks[0].detail.includes(`Payment count (${api.MAX_PAYMENT_COUNT + 1}) exceeds maximum allowed limit of ${api.MAX_PAYMENT_COUNT}`));

  // 4. Max object key count exceeded (object bomb).
  const keyParts = [];
  for (let i = 0; i <= api.MAX_JSON_OBJECT_KEYS; i++) {
    keyParts.push(`"k${i}":1`);
  }
  const objBomb = "{" + keyParts.join(",") + "}";
  const resObjBomb = await api.verifyAuditBundle({
    jsonBytes: new Uint8Array(Buffer.from(objBomb, "utf8"))
  });
  assert.equal(resObjBomb.valid, false);
  assert.ok(resObjBomb.checks[0].detail.includes("object key count exceeds maximum allowed limit"));

  // 5. Oversized JSON byte length rejected without parsing.
  const fakeHuge = new Uint8Array(api.MAX_REPORT_JSON_BYTES + 1);
  const resHuge = await api.verifyAuditBundle({ jsonBytes: fakeHuge });
  assert.equal(resHuge.valid, false);
  assert.ok(resHuge.checks[0].detail.includes("exceeds maximum allowed size"));

  // 6. #scope-notice discloses narrower browser bounds vs CLI.
  await api.renderResults(resDeep);
  const scopeText = byId.get("scope-notice").textContent;
  assert.ok(scopeText.includes("50,000 payments"), "scope notice must disclose payment cap");
  assert.ok(scopeText.includes("100,000 generic JSON array elements"), "scope notice must disclose generic array cap");
  assert.ok(scopeText.includes("128 MiB CSV"), "scope notice must disclose CSV cap");
  assert.ok(scopeText.includes("zecaudit verify-report"), "scope notice must mention CLI fallback");
});

test("issue18_adversarial_freeze_edges_giant_number_object_bomb_and_large_string_csv", async () => {
  const { api } = loadVerifierSandbox();

  // 1. Oversized million-digit integer, fractional, and exponent tokens rejected quickly before BigInt.
  const hugeInt = "9".repeat(1_000_000);
  const t0 = Date.now();
  await assert.rejects(
    () => api.parseStrictJsonAsync(hugeInt),
    /number token exceeds maximum allowed length/
  );
  const dtInt = Date.now() - t0;
  assert.ok(dtInt < 500, `giant integer must fail fast (took ${dtInt}ms)`);

  assert.throws(
    () => api.parseStrictJson(hugeInt),
    /number token exceeds maximum allowed length/
  );
  assert.throws(
    () => api.parseStrictJson("1." + "5".repeat(200)),
    /number token exceeds maximum allowed length/
  );
  assert.throws(
    () => api.parseStrictJson("1e+" + "9".repeat(200)),
    /number token exceeds maximum allowed length/
  );

  // 2. Multi-MiB JSON string yields periodically without blocking the event loop.
  const largeStrPayload = '"' + "a".repeat(3 * 1024 * 1024) + '"';
  let jsonTicks = 0;
  let jsonDone = false;
  function jsonHeartbeat() {
    if (!jsonDone) {
      jsonTicks++;
      setTimeout(jsonHeartbeat, 0);
    }
  }
  setTimeout(jsonHeartbeat, 0);
  const parsedLarge = await api.parseStrictJsonAsync(largeStrPayload);
  jsonDone = true;
  assert.equal(parsedLarge.length, 3 * 1024 * 1024);
  assert.ok(jsonTicks >= 5, `expected measurable event-loop yields on 3 MiB JSON string (ticks=${jsonTicks})`);

  // 3. Multi-MiB single quoted and unquoted CSV fields yield periodically.
  const header = "network,block_height,txid,pool,output_index,amount_zat,amount_zec,detected,sender_identified,classification,limitations,memo_status\n";
  const bigCell = "x".repeat(3 * 1024 * 1024);

  const quotedCsv = new Uint8Array(Buffer.from(
    header + `regtest,1,aa,sapling,0,1,0.00000001,true,false,u,"${bigCell}",empty\n`,
    "utf8"
  ));
  let qTicks = 0;
  let qDone = false;
  function qHeartbeat() {
    if (!qDone) {
      qTicks++;
      setTimeout(qHeartbeat, 0);
    }
  }
  setTimeout(qHeartbeat, 0);
  await api.validateCsvHeaderAndRowsAsync(quotedCsv, false, 1, true);
  qDone = true;
  assert.ok(qTicks >= 5, `expected measurable event-loop yields on 3 MiB quoted CSV field (ticks=${qTicks})`);

  const unquotedCsv = new Uint8Array(Buffer.from(
    header + `regtest,1,aa,sapling,0,1,0.00000001,true,false,u,${bigCell},empty\n`,
    "utf8"
  ));
  let uTicks = 0;
  let uDone = false;
  function uHeartbeat() {
    if (!uDone) {
      uTicks++;
      setTimeout(uHeartbeat, 0);
    }
  }
  setTimeout(uHeartbeat, 0);
  await api.validateCsvHeaderAndRowsAsync(unquotedCsv, false, 1, true);
  uDone = true;
  assert.ok(uTicks >= 5, `expected measurable event-loop yields on 3 MiB unquoted CSV field (ticks=${uTicks})`);
});

test("issue18_large_report_chunked_async_yields_without_freezing", async () => {
  const { api } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();

  const count = 1200;
  const payments = [];
  for (let i = 0; i < count; i++) {
    payments.push(makePayment({
      txid: i.toString(16).padStart(64, "0"),
      pool: "ironwood",
      output_index: 0,
      amount_zat: 10000,
      amount_zec: formatZat(10000),
      block_height: 100,
      confirmations: 11
    }));
  }
  const b = buildSignedBundle(api, kp, {
    schemaVersion: "1.1.0",
    payments
  });

  let ticks = 0;
  let done = false;
  const progressEvents = [];
  function heartbeat() {
    if (!done) {
      ticks++;
      setTimeout(heartbeat, 0);
    }
  }
  setTimeout(heartbeat, 0);

  const res = await api.verifyAuditBundle({
    jsonBytes: b.jsonBytes,
    csvBytes: b.csvBytes,
    pdfBytes: b.pdfBytes,
    expectedPubkeyText: kp.pkHex,
    chunkSize: 100,
    onProgress(info) {
      progressEvents.push(info.phase);
    }
  });
  done = true;

  assert.equal(res.valid, true);
  assert.equal(res.statusCode, "VALID_PINNED");
  assert.ok(ticks >= 1, `expected event-loop yields (ticks=${ticks})`);
  assert.ok(progressEvents.length >= 3, `expected progress updates (count=${progressEvents.length})`);
});

test("issue18_stale_verdict_cancelled_and_cleared_on_file_change", async () => {
  const { byId } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();
  const { api } = loadVerifierSandbox();

  const makeMockFile = (name, bytes) => ({
    name,
    size: bytes.length,
    async arrayBuffer() {
      return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
    }
  });

  const smallA = buildSignedBundle(api, kp, { schemaVersion: "1.1.0" });
  const largePayments = [];
  for (let i = 0; i < 600; i++) {
    largePayments.push(makePayment({
      txid: (i + 1).toString(16).padStart(64, "0"),
      pool: "sapling",
      output_index: 0,
      amount_zat: 5000,
      amount_zec: formatZat(5000),
      block_height: 105,
      confirmations: 6
    }));
  }
  const largeB = buildSignedBundle(api, kp, { schemaVersion: "1.1.0", payments: largePayments });
  const invalidC = new Uint8Array(Buffer.from('{"__proto__":{}}', "utf8"));

  const inputJson = byId.get("input-json");
  const inputCsv = byId.get("input-csv");
  const inputPdf = byId.get("input-pdf");
  const inputPub = byId.get("input-pubkey-text");
  const btnVerify = byId.get("btn-verify");
  const resultsRoot = byId.get("results-root");
  const banner = byId.get("verdict-banner");

  const flush = () => new Promise((r) => setTimeout(r, 15));

  // Load and verify valid report A.
  inputJson.files = [makeMockFile("a.json", smallA.jsonBytes)];
  inputJson.dispatchEvent("change");
  await flush();
  inputCsv.files = [makeMockFile("a.csv", smallA.csvBytes)];
  inputCsv.dispatchEvent("change");
  await flush();
  inputPdf.files = [makeMockFile("a.pdf", smallA.pdfBytes)];
  inputPdf.dispatchEvent("change");
  await flush();
  inputPub.value = kp.pkHex;
  inputPub.dispatchEvent("input");
  btnVerify.dispatchEvent("click");
  await new Promise((r) => setTimeout(r, 120));
  assert.equal(resultsRoot.classList.contains("hidden"), false);
  assert.match(banner.textContent, /VALID \(Pinned Key Match\)/);

  // Start verifying large report B, then immediately switch to invalid file C mid-flight.
  inputJson.files = [makeMockFile("b.json", largeB.jsonBytes)];
  inputJson.dispatchEvent("change");
  assert.equal(resultsRoot.classList.contains("hidden"), true, "previous verdict must clear immediately on file change");
  assert.equal(banner.textContent, "");
  await flush();
  inputCsv.files = [makeMockFile("b.csv", largeB.csvBytes)];
  inputCsv.dispatchEvent("change");
  await flush();
  inputPdf.files = [makeMockFile("b.pdf", largeB.pdfBytes)];
  inputPdf.dispatchEvent("change");
  await flush();

  btnVerify.dispatchEvent("click");
  // Switch file immediately while B is in flight.
  await new Promise((r) => setTimeout(r, 2));
  inputJson.files = [makeMockFile("c.json", invalidC)];
  inputJson.dispatchEvent("change");
  assert.equal(resultsRoot.classList.contains("hidden"), true, "results must stay hidden immediately after changing to C");
  assert.equal(byId.get("payments-heading").textContent, "");

  // Wait for any stale promises from B to drain and ensure B's verdict never appears.
  await new Promise((r) => setTimeout(r, 150));
  assert.equal(resultsRoot.classList.contains("hidden"), true, "stale verdict from B must never survive file change");
  assert.equal(banner.textContent, "");
});

test("issue23_verifier_static_invariants_and_ci_gate_enforces_node", async () => {
  const ciText = fs.readFileSync(CI_YML_PATH, "ascii");
  assert.ok(!ciText.includes("node not available for syntax check"), "CI must not silently skip when node is unavailable");
  assert.ok(ciText.includes("node verifier/test_verifier.js"), "CI must run functional verifier tests");
  assert.ok(ciText.includes('sys.exit("FAIL: node is required'), "CI static gate must exit non-zero when node is missing");

  // Confirm pure ASCII across verifier HTML.
  const rawHtml = fs.readFileSync(VERIFIER_HTML_PATH);
  for (let i = 0; i < rawHtml.length; i++) {
    assert.ok(rawHtml[i] < 128, `non-ASCII byte at offset ${i} in verifier.html`);
  }
});

test("issue5_rejects_unknown_and_contradictory_classification_and_exempts_legacy", async () => {
  const { api, byId } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();

  // 1. Unknown and prototype-key classification / verification_status / risk_assessment fail closed.
  const badEnumValues = [
    "No known risk indicators detected",
    "Unknown custom label",
    "High-risk",
    "__proto__",
    "constructor",
    "toString",
    "valueOf"
  ];
  for (const field of ["classification", "verification_status", "risk_assessment"]) {
    for (const badVal of badEnumValues) {
      const b = buildSignedBundle(api, kp, {
        schemaVersion: "1.1.0",
        payments: [makePayment({ [field]: badVal })]
      });
      const res = await api.verifyAuditBundle({
        jsonBytes: b.jsonBytes,
        csvBytes: b.csvBytes,
        pdfBytes: b.pdfBytes,
        expectedPubkeyText: kp.pkHex
      });
      assert.equal(res.valid, false, `${field}='${badVal}' must fail closed`);
      assert.equal(res.statusCode, "INVALID");
      assert.equal(Object.prototype.polluted, undefined);
    }
  }

  // 2. Valid baseline covering all pools and transparent variants passes on 1.1.0 and modern 1.0.0.
  const validAll = [
    makePayment({
      txid: "01".repeat(32),
      pool: "transparent",
      sender_identified: true,
      verification_status: "Cryptographically Verified Receipt (Transparent Inputs Inspected)",
      risk_assessment: "No automated risk indicators triggered",
      classification: CLASSIFICATION_NO_RISK,
      limitations: "Transparent inputs are observable on-chain.",
      memo_status: "not_applicable",
      memo: null
    }),
    makePayment({
      txid: "02".repeat(32),
      pool: "transparent",
      sender_identified: false,
      verification_status: "Cryptographically Verified Receipt (Transparent Inputs Inspected)",
      risk_assessment: "No automated risk indicators triggered",
      classification: CLASSIFICATION_NO_RISK,
      limitations: "Coinbase reward output.",
      memo_status: "not_applicable",
      memo: null
    }),
    makePayment({
      txid: "03".repeat(32),
      pool: "transparent",
      sender_identified: false,
      verification_status: "Cryptographically Verified Receipt (Shielded-Funded Transparent Output)",
      risk_assessment: "Insufficient on-chain visibility for automated risk screening",
      classification: CLASSIFICATION_UNVERIFIABLE,
      limitations: "Mixed transaction combining transparent inputs with shielded spends.",
      memo_status: "not_applicable",
      memo: null
    }),
    makePayment({ txid: "04".repeat(32), pool: "sapling" }),
    makePayment({ txid: "05".repeat(32), pool: "orchard" }),
    makePayment({ txid: "06".repeat(32), pool: "ironwood" })
  ];
  for (const [schemaVersion, toolVersion] of [["1.1.0", "0.2.7"], ["1.0.0", "0.2.7"], ["1.0.0", "0.2.0"]]) {
    const bOk = buildSignedBundle(api, kp, {
      schemaVersion,
      metadataOverrides: { tool_version: toolVersion },
      payments: validAll
    });
    const resOk = await api.verifyAuditBundle({
      jsonBytes: bOk.jsonBytes,
      csvBytes: bOk.csvBytes,
      pdfBytes: schemaVersion === "1.1.0" ? bOk.pdfBytes : undefined,
      expectedPubkeyText: kp.pkHex
    });
    assert.equal(resOk.valid, true, `valid baseline must pass on ${schemaVersion}/${toolVersion}`);
  }

  // 3. Contradictory golden vectors rejected on schema 1.1.0 and modern 1.0.0.
  const contradictoryPayments = [];
  for (const pool of ["sapling", "orchard", "ironwood"]) {
    contradictoryPayments.push([`${pool}_sender_true`, makePayment({ pool, sender_identified: true })]);
    contradictoryPayments.push([`${pool}_no_risk`, makePayment({
      pool,
      classification: CLASSIFICATION_NO_RISK,
      risk_assessment: "No automated risk indicators triggered"
    })]);
    contradictoryPayments.push([`${pool}_risk_mismatch`, makePayment({
      pool,
      risk_assessment: "No automated risk indicators triggered"
    })]);
    contradictoryPayments.push([`${pool}_transparent_vs`, makePayment({
      pool,
      verification_status: "Cryptographically Verified Receipt (Transparent Inputs Inspected)"
    })]);
  }
  contradictoryPayments.push(["mixed_sender_true", makePayment({
    pool: "transparent",
    sender_identified: true,
    verification_status: "Cryptographically Verified Receipt (Shielded-Funded Transparent Output)",
    risk_assessment: "Insufficient on-chain visibility for automated risk screening",
    classification: CLASSIFICATION_UNVERIFIABLE,
    memo_status: "not_applicable"
  })]);
  contradictoryPayments.push(["mixed_no_risk", makePayment({
    pool: "transparent",
    sender_identified: false,
    verification_status: "Cryptographically Verified Receipt (Shielded-Funded Transparent Output)",
    risk_assessment: "No automated risk indicators triggered",
    classification: CLASSIFICATION_NO_RISK,
    memo_status: "not_applicable"
  })]);
  contradictoryPayments.push(["unverifiable_t_blank_lim", makePayment({
    pool: "transparent",
    sender_identified: false,
    verification_status: "Cryptographically Verified Receipt (Shielded-Funded Transparent Output)",
    risk_assessment: "Insufficient on-chain visibility for automated risk screening",
    classification: CLASSIFICATION_UNVERIFIABLE,
    limitations: "   ",
    memo_status: "not_applicable"
  })]);
  contradictoryPayments.push(["t_inspected_unverifiable", makePayment({
    pool: "transparent",
    sender_identified: true,
    verification_status: "Cryptographically Verified Receipt (Transparent Inputs Inspected)",
    risk_assessment: "Insufficient on-chain visibility for automated risk screening",
    classification: CLASSIFICATION_UNVERIFIABLE,
    memo_status: "not_applicable"
  })]);
  contradictoryPayments.push(["missing_vs", makePayment({ pool: "sapling", verification_status: null })]);
  contradictoryPayments.push(["missing_ra", makePayment({ pool: "sapling", risk_assessment: null })]);

  for (const [schemaVersion, toolVersion] of [["1.1.0", "0.2.7"], ["1.0.0", "0.2.7"], ["1.0.0", "0.2.0"]]) {
    for (const [label, payment] of contradictoryPayments) {
      const bBad = buildSignedBundle(api, kp, {
        schemaVersion,
        metadataOverrides: { tool_version: toolVersion },
        payments: [payment]
      });
      const resBad = await api.verifyAuditBundle({
        jsonBytes: bBad.jsonBytes,
        csvBytes: bBad.csvBytes,
        pdfBytes: schemaVersion === "1.1.0" ? bBad.pdfBytes : undefined,
        expectedPubkeyText: kp.pkHex
      });
      assert.equal(resBad.valid, false, `${label} must fail on ${schemaVersion}/${toolVersion}`);
      assert.equal(resBad.statusCode, "INVALID");
      assert.ok(
        resBad.checks.some((c) => c.status === "FAIL" && c.detail.includes("classification consistency")),
        `expected classification consistency failure for ${label} on ${schemaVersion}/${toolVersion}`
      );
    }
  }

  // 4. True legacy v0.1.0 report still verifies with named legacy_classification_consistency_exemption.
  const legacyPay = makePayment({
    pool: "sapling",
    sender_identified: true,
    confirmations: null,
    verification_status: null,
    risk_assessment: null
  });
  const legacyCsv = makeLegacyCsvBytes([legacyPay], false);
  const bLegacy = buildSignedBundle(api, kp, {
    schemaVersion: "1.0.0",
    metadataOverrides: {
      tool_version: "0.1.0",
      report_id: null,
      signing_key_fingerprint: null,
      min_confirmations_applied: null,
      scanned_ranges: [],
      unscanned_gaps: null,
      coverage_complete: null,
      end_block_hash: ""
    },
    payments: [legacyPay],
    csvBytes: legacyCsv
  });
  const resLegacy = await api.verifyAuditBundle({
    jsonBytes: bLegacy.jsonBytes,
    csvBytes: bLegacy.csvBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resLegacy.valid, true, "true legacy v0.1.0 report must verify with exemption");
  assert.ok(resLegacy.legacyExemptions.includes("legacy_classification_consistency_exemption"));
  assert.ok(resLegacy.warnings.some((w) => w.includes("legacy_classification_consistency_exemption")));

  // 5. #scope-notice no longer marks cross-field pool/classification consistency as untracked.
  await api.renderResults(resLegacy);
  const scopeText = byId.get("scope-notice").textContent;
  assert.ok(!scopeText.includes("Cross-field pool/classification consistency is tracked"));
});

test("issue15_golden_rust_exported_1_1_0_with_populated_pool_coverage", async () => {
  const { api, byId } = loadVerifierSandbox();
  const enc = new TextEncoder();
  const pubkeyHex = "62a611b472d89b0e5fc93c069b9f700b4c552d55bc0e87b56008ef17b6b2bebe";
  const jsonText = "{\n  \"metadata\": {\n    \"tool_name\": \"zecaudit\",\n    \"tool_version\": \"0.2.7\",\n    \"report_schema_version\": \"1.1.0\",\n    \"report_id\": \"zecaudit-ce7806eb-326f-4a08-a6bb-53508fbe98ff\",\n    \"signing_key_fingerprint\": \"7cb8c4eeba865f0b\",\n    \"network\": \"regtest\",\n    \"start_height\": 1,\n    \"end_height\": 100,\n    \"scanned_height_range\": \"1..=100\",\n    \"scanned_ranges\": [\n      \"1..=100\"\n    ],\n    \"unscanned_gaps\": [],\n    \"coverage_complete\": true,\n    \"min_confirmations_applied\": 1,\n    \"excluded_unconfirmed_count\": 0,\n    \"end_block_hash\": \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\n    \"transparent_gap_limit\": 20,\n    \"latest_scan_run_id\": 2,\n    \"latest_scan_at_utc\": \"2026-12-22T18:20:48Z\",\n    \"total_scan_runs\": 2,\n    \"memos_included\": false,\n    \"generated_at_utc\": \"2026-12-22T18:20:48Z\",\n    \"pool_coverage\": {\n      \"transparent\": {\n        \"status\": \"scanned\",\n        \"scanned_ranges\": [\n          \"1..=100\"\n        ]\n      },\n      \"sapling\": {\n        \"status\": \"partial\",\n        \"scanned_ranges\": [\n          \"1..=50\"\n        ]\n      },\n      \"orchard\": {\n        \"status\": \"not_scanned\"\n      },\n      \"ironwood\": {\n        \"status\": \"not_scanned\"\n      }\n    },\n    \"missing_prev_hash_override\": {\n      \"used\": false,\n      \"affected_scan_runs\": 0,\n      \"missing_prev_hash_blocks\": 0\n    }\n  },\n  \"methodology_and_limitations\": {\n    \"verification_scope\": \"All shielded notes across Sapling, Orchard, and Ironwood (NU6.3) were detected locally via trial decryption using a read-only Unified Incoming Viewing Key (UIVK). Transparent external p2pkh receiving addresses (m/44'/133'/account'/0/i) were derived locally in consecutive dynamic gap-limit batches and queried against the local Zaino gRPC indexer until a full empty batch was observed. No seed phrase or spending key was ever requested, and no viewing key material was logged, persisted in SQLite, or transmitted over any network.\",\n    \"cryptographic_integrity\": \"Cryptographic Integrity: The Ed25519 signatures and SHA-256 digests (payload_sha256, csv_sha256, and bundle_manifest.payload.pdf_sha256) prove only that audit_report.json, audit_report.csv, and audit_report.pdf have not been altered since they were signed by the holder of the Ed25519 signing key. A VALID verification result confirms tamper-evidence of the exported artifacts, not independent blockchain attestation.\",\n    \"data_completeness\": \"Data Completeness: The signature does not by itself prove that all historical donations to the wallet are included. Completeness depends on scanning from the true wallet creation (birthday) height through the target end height (see metadata.scanned_height_range) using a trustworthy, fully synced Zaino indexer, and on all transparent receipts occurring within consecutive dynamic gap-limit batches (metadata.transparent_gap_limit reflects the minimum effective gap limit across all covered heights, while latest_scan_run_id and latest_scan_at_utc refer to the latest scan run covering end_height). Export fails closed if any stored donation falls outside metadata.scanned_ranges. When present, metadata.missing_prev_hash_override reports totals across recorded surviving scan runs contributing to covered height intervals (counts may still reflect overlapping rescans), while unrecorded_scan_runs discloses contributing runs lacking recorded override metadata (omitting missing_prev_hash_override means no contributing run recorded override metadata, never that the override was unused).\",\n    \"shielded_pool_limitations\": \"Zcash shielded pools (Sapling, Orchard, and Ironwood) cryptographically conceal sender addresses and funding provenance on-chain. An Incoming Viewing Key proves receipt of confirmed funds and exact amounts, but cannot cryptographically identify the sender or source pool for shielded transactions or shielded-to-transparent deshielding outputs. Such transactions are explicitly labeled as 'Insufficient information / Unverifiable' with sender_identified set to false. Any decrypted memo text is self-declared free text from the sender (not cryptographic proof of identity) and is redacted by default unless --include-memos is explicitly enabled.\",\n    \"classification_definitions\": [\n      {\n        \"label\": \"No automated risk flags triggered (not an AML/compliance clearance)\",\n        \"meaning\": \"Observable transparent inputs or coinbase origins were inspected with no automated risk flags triggered in local verification scope. This is NOT an AML, KYC, or legal compliance clearance, and real-world identity cannot be established from chain data alone.\"\n      },\n      {\n        \"label\": \"Potential risk indicators detected\",\n        \"meaning\": \"Observable on-chain data triggered a locally configured review indicator requiring manual compliance follow-up.\"\n      },\n      {\n        \"label\": \"High-risk association detected\",\n        \"meaning\": \"Observable transparent input data matched a verified high-risk indicator under local screening rules.\"\n      },\n      {\n        \"label\": \"Insufficient information / Unverifiable\",\n        \"meaning\": \"Sender address or funding provenance is cryptographically hidden (e.g., Sapling, Orchard, Ironwood, or shielded-funded transparent output) and cannot be verified from viewing keys alone.\"\n      }\n    ]\n  },\n  \"summary\": {\n    \"transparent\": {\n      \"count\": 0,\n      \"total_zat\": 0,\n      \"total_zec\": \"0.00000000\"\n    },\n    \"sapling\": {\n      \"count\": 1,\n      \"total_zat\": 75000000,\n      \"total_zec\": \"0.75000000\"\n    },\n    \"orchard\": {\n      \"count\": 0,\n      \"total_zat\": 0,\n      \"total_zec\": \"0.00000000\"\n    },\n    \"ironwood\": {\n      \"count\": 0,\n      \"total_zat\": 0,\n      \"total_zec\": \"0.00000000\"\n    },\n    \"total\": {\n      \"count\": 1,\n      \"total_zat\": 75000000,\n      \"total_zec\": \"0.75000000\"\n    }\n  },\n  \"payments\": [\n    {\n      \"network\": \"regtest\",\n      \"txid\": \"1111111111111111111111111111111111111111111111111111111111111111\",\n      \"pool\": \"sapling\",\n      \"output_index\": 0,\n      \"amount_zat\": 75000000,\n      \"amount_zec\": \"0.75000000\",\n      \"block_height\": 25,\n      \"confirmations\": 76,\n      \"detected\": true,\n      \"sender_identified\": false,\n      \"verification_status\": \"Cryptographically Verified Receipt (Shielded Unverifiable Origin)\",\n      \"risk_assessment\": \"Insufficient on-chain visibility for automated risk screening\",\n      \"classification\": \"Insufficient information / Unverifiable\",\n      \"limitations\": \"Sapling shielded transaction: sender address and funding origin are cryptographically hidden on-chain and cannot be verified from a viewing key.\",\n      \"memo_status\": \"empty\",\n      \"memo\": null\n    }\n  ],\n  \"csv_sha256\": \"286d18c7c4b7ade7bf89a878e4614cb62817edfac8b9177d47c10ed00b63564c\",\n  \"signature\": {\n    \"algorithm\": \"Ed25519\",\n    \"public_key_hex\": \"62a611b472d89b0e5fc93c069b9f700b4c552d55bc0e87b56008ef17b6b2bebe\",\n    \"payload_sha256\": \"a92aa1cc055de7f716c16a4744d13efd54e5c2d7966263bb6e8728497c7c596d\",\n    \"signature_hex\": \"64a617d038075f98d114100ff7917d6120120c5307324588a963ae4d653988d35d02afc6ec3b6230f47dc0f06db7e358ff8bf9e6ccdc208e91fd3db16251c50a\"\n  },\n  \"bundle_manifest\": {\n    \"payload\": {\n      \"bundle_schema_version\": \"1.1.0\",\n      \"report_id\": \"zecaudit-ce7806eb-326f-4a08-a6bb-53508fbe98ff\",\n      \"signing_key_fingerprint\": \"7cb8c4eeba865f0b\",\n      \"report_payload_sha256\": \"a92aa1cc055de7f716c16a4744d13efd54e5c2d7966263bb6e8728497c7c596d\",\n      \"report_signature_hex\": \"64a617d038075f98d114100ff7917d6120120c5307324588a963ae4d653988d35d02afc6ec3b6230f47dc0f06db7e358ff8bf9e6ccdc208e91fd3db16251c50a\",\n      \"csv_sha256\": \"286d18c7c4b7ade7bf89a878e4614cb62817edfac8b9177d47c10ed00b63564c\",\n      \"csv_bytes\": 621,\n      \"pdf_sha256\": \"0b845bb50d2463e60751792ea33ed1a93f8363587ccee9ed55bc3888c7a89ab8\",\n      \"pdf_bytes\": 15120\n    },\n    \"signature\": {\n      \"algorithm\": \"Ed25519\",\n      \"public_key_hex\": \"62a611b472d89b0e5fc93c069b9f700b4c552d55bc0e87b56008ef17b6b2bebe\",\n      \"payload_sha256\": \"b65f42b93452b3c48d90c98af6a4eaffe3791f1999a3c3e0b5916aaf85082900\",\n      \"signature_hex\": \"d871bd76f8dd181c3c24fac8c1a2b3e2463b877f924afa37099093e257eaf8be8b2345e8613571a83cd33a33b8702491df84f2e3b0166848ad179ab2b99e910a\"\n    }\n  }\n}";
  const csvText = "network,block_height,confirmations,txid,pool,output_index,amount_zat,amount_zec,detected,sender_identified,verification_status,risk_assessment,classification,limitations,memo_status\nregtest,25,76,1111111111111111111111111111111111111111111111111111111111111111,sapling,0,75000000,0.75000000,true,false,Cryptographically Verified Receipt (Shielded Unverifiable Origin),Insufficient on-chain visibility for automated risk screening,Insufficient information / Unverifiable,Sapling shielded transaction: sender address and funding origin are cryptographically hidden on-chain and cannot be verified from a viewing key.,empty\n";
  const pdfBase64 = [
    "JVBERi0xLjcKJYCAgIAKCjEgMCBvYmoKPDwKICAvVHlwZSAvQ2F0YWxvZwogIC9QYWdlcyAyIDAgUgo+PgplbmRvYmoKCjIgMCBv",
    "YmoKPDwKICAvVHlwZSAvUGFnZXMKICAvS2lkcyBbNiAwIFIgOCAwIFJdCiAgL0NvdW50IDIKPj4KZW5kb2JqCgozIDAgb2JqCjw8",
    "CiAgL1R5cGUgL0ZvbnQKICAvU3VidHlwZSAvVHlwZTEKICAvQmFzZUZvbnQgL0hlbHZldGljYQo+PgplbmRvYmoKCjQgMCBvYmoK",
    "PDwKICAvVHlwZSAvRm9udAogIC9TdWJ0eXBlIC9UeXBlMQogIC9CYXNlRm9udCAvSGVsdmV0aWNhLUJvbGQKPj4KZW5kb2JqCgo1",
    "IDAgb2JqCjw8CiAgL1R5cGUgL0ZvbnQKICAvU3VidHlwZSAvVHlwZTEKICAvQmFzZUZvbnQgL0NvdXJpZXIKPj4KZW5kb2JqCgo2",
    "IDAgb2JqCjw8CiAgL1R5cGUgL1BhZ2UKICAvTWVkaWFCb3ggWzAgMCA1OTUgODQyXQogIC9QYXJlbnQgMiAwIFIKICAvQ29udGVu",
    "dHMgNyAwIFIKICAvUmVzb3VyY2VzIDw8CiAgICAvRm9udCA8PAogICAgICAvRjEgMyAwIFIKICAgICAgL0YyIDQgMCBSCiAgICAg",
    "IC9GMyA1IDAgUgogICAgPj4KICA+Pgo+PgplbmRvYmoKCjcgMCBvYmoKPDwKICAvTGVuZ3RoIDcyOTIKPj4Kc3RyZWFtCnEKMC4x",
    "IDAuMjIgMC4zOCByZwo0NiA3NTYgNTAzIDUyIHJlCmYKUQpxCjEgMSAxIHJnCkJUCi9GMiAxNiBUZgo2MCA3ODYgVGQKKFplY0F1",
    "ZGl0IC0gVmVyaWZpYWJsZSBaY2FzaCBEb25hdGlvbiBBdWRpdCBSZXBvcnQpIFRqCkVUClEKcQowLjg0IDAuOSAwLjk2IHJnCkJU",
    "Ci9GMSA5LjUgVGYKNjAgNzY4IFRkCihMb2NhbC1GaXJzdCBTZWxlY3RpdmUgRGlzY2xvc3VyZSBSZXBvcnQgIHwgIE5ldHdvcms6",
    "IFJFR1RFU1QgIHwgIFRvb2wgdjAuMi43KSBUagpFVApRCnEKMC4xIDAuMjIgMC4zOCByZwpCVAovRjIgMTIgVGYKNDYgNzMwIFRk",
    "CigxLiBBdWRpdCBNZXRhZGF0YSkgVGoKRVQKUQpxCjAuNzUgMC44IDAuODggUkcKMC44IHcKNDYgNzI1IG0KNTQ5IDcyNSBsClMK",
    "UQpxCjAuMiAwLjIgMC4yIHJnCkJUCi9GMiA5LjUgVGYKNDYgNzExIFRkCihSZXBvcnQgSUQ6KSBUagpFVApRCnEKMC4xMiAwLjEy",
    "IDAuMTIgcmcKQlQKL0YzIDkgVGYKMTkxIDcxMSBUZAooemVjYXVkaXQtY2U3ODA2ZWItMzI2Zi00YTA4LWE2YmItNTM1MDhmYmU5",
    "OGZmKSBUagpFVApRCnEKMC4yIDAuMiAwLjIgcmcKQlQKL0YyIDkuNSBUZgo0NiA2OTcgVGQKKFNpZ25pbmcgS2V5IEZpbmdlcnBy",
    "aW50OikgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMyA5IFRmCjE5MSA2OTcgVGQKKDdjYjhjNGVlYmE4NjVmMGIp",
    "IFRqCkVUClEKcQowLjIgMC4yIDAuMiByZwpCVAovRjIgOS41IFRmCjQ2IDY4MyBUZAooVG9vbCAmIFNjaGVtYTopIFRqCkVUClEK",
    "cQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjEgOSBUZgoxOTEgNjgzIFRkCih6ZWNhdWRpdCB2MC4yLjcgKHNjaGVtYSAxLjEuMCkp",
    "IFRqCkVUClEKcQowLjIgMC4yIDAuMiByZwpCVAovRjIgOS41IFRmCjQ2IDY2OSBUZAooTmV0d29yazopIFRqCkVUClEKcQowLjEy",
    "IDAuMTIgMC4xMiByZwpCVAovRjEgOSBUZgoxOTEgNjY5IFRkCihyZWd0ZXN0KSBUagpFVApRCnEKMC4yIDAuMiAwLjIgcmcKQlQK",
    "L0YyIDkuNSBUZgo0NiA2NTUgVGQKKFNjYW5uZWQgSGVpZ2h0IFJhbmdlOikgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJU",
    "Ci9GMSA5IFRmCjE5MSA2NTUgVGQKKDEuLj0xMDAgKGluY2x1c2l2ZSkpIFRqCkVUClEKcQowLjIgMC4yIDAuMiByZwpCVAovRjIg",
    "OS41IFRmCjQ2IDY0MSBUZAooQ292ZXJhZ2UgU3RhdHVzOikgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMSA5IFRm",
    "CjE5MSA2NDEgVGQKKENvbXBsZXRlIChjb250aWd1b3VzIHNjYW5uZWQgcmFuZ2UpKSBUagpFVApRCnEKMC4yIDAuMiAwLjIgcmcK",
    "QlQKL0YyIDkuNSBUZgo0NiA2MjcgVGQKKENoYWluIENvbnRpbnVpdHk6KSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQK",
    "L0YxIDkgVGYKMTkxIDYyNyBUZAooU3RyaWN0IHByZXZfaGFzaCBjb250aW51aXR5IGVuZm9yY2VkIGFjcm9zcyBhbGwgcmVjb3Jk",
    "ZWQgcnVucykgVGoKRVQKUQpxCjAuMiAwLjIgMC4yIHJnCkJUCi9GMiA5LjUgVGYKNDYgNjEzIFRkCihQb29sIENvdmVyYWdlOikg",
    "VGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMSA5IFRmCjE5MSA2MTMgVGQKKFQ6c2Nhbm5lZCBTOnBhcnRpYWwgTzpu",
    "b3Rfc2Nhbm5lZCBJOm5vdF9zY2FubmVkKSBUagpFVApRCnEKMC4yIDAuMiAwLjIgcmcKQlQKL0YyIDkuNSBUZgo0NiA1OTkgVGQK",
    "KEVuZCBCbG9jayBIYXNoOikgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMyA5IFRmCjE5MSA1OTkgVGQKKGJiYmJi",
    "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmIpIFRqCkVUClEKcQowLjIg",
    "MC4yIDAuMiByZwpCVAovRjIgOS41IFRmCjQ2IDU4NSBUZAooVHJhbnNwYXJlbnQgR2FwIExpbWl0OikgVGoKRVQKUQpxCjAuMTIg",
    "MC4xMiAwLjEyIHJnCkJUCi9GMSA5IFRmCjE5MSA1ODUgVGQKKDIwIHAycGtoIGluZGljZXMgKG1pbiBlZmZlY3RpdmUgYWNyb3Nz",
    "IGNvdmVyZWQgaGVpZ2h0cykpIFRqCkVUClEKcQowLjIgMC4yIDAuMiByZwpCVAovRjIgOS41IFRmCjQ2IDU3MSBUZAooVGlwIFNj",
    "YW4gUnVuOikgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMSA5IFRmCjE5MSA1NzEgVGQKKFJ1biAjMiBhdCAyMDI2",
    "LTEyLTIyVDE4OjIwOjQ4WiAoMiB0b3RhbCBydW5zKSkgVGoKRVQKUQpxCjAuMiAwLjIgMC4yIHJnCkJUCi9GMiA5LjUgVGYKNDYg",
    "NTU3IFRkCihNaW4gQ29uZmlybWF0aW9uczopIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjEgOSBUZgoxOTEgNTU3",
    "IFRkCigxIGJsb2NrKHMpICgwIGV4Y2x1ZGVkKSkgVGoKRVQKUQpxCjAuMiAwLjIgMC4yIHJnCkJUCi9GMiA5LjUgVGYKNDYgNTQz",
    "IFRkCihNZW1vIERpc2Nsb3N1cmU6KSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YxIDkgVGYKMTkxIDU0MyBUZAoo",
    "UmVkYWN0ZWQgYnkgZGVmYXVsdCAocGFzcyAtLWluY2x1ZGUtbWVtb3MgdG8gZGlzY2xvc2UpKSBUagpFVApRCnEKMC4yIDAuMiAw",
    "LjIgcmcKQlQKL0YyIDkuNSBUZgo0NiA1MjkgVGQKKFJlcG9ydCBHZW5lcmF0ZWQgKFVUQyk6KSBUagpFVApRCnEKMC4xMiAwLjEy",
    "IDAuMTIgcmcKQlQKL0YxIDkgVGYKMTkxIDUyOSBUZAooMjAyNi0xMi0yMlQxODoyMDo0OFopIFRqCkVUClEKcQowLjIgMC4yIDAu",
    "MiByZwpCVAovRjIgOS41IFRmCjQ2IDUxNSBUZAooQ29uZmlybWF0aW9uIFNuYXBzaG90OikgVGoKRVQKUQpxCjAuMTIgMC4xMiAw",
    "LjEyIHJnCkJUCi9GMSA5IFRmCjE5MSA1MTUgVGQKKE1lYXN1cmVkIGF0IGVuZF9oZWlnaHQgMTAwIChub3QgbGl2ZSBjaGFpbiB0",
    "aXApKSBUagpFVApRCnEKMC4xIDAuMjIgMC4zOCByZwpCVAovRjIgMTIgVGYKNDYgNDkzIFRkCigyLiBEb25hdGlvbiBTdW1tYXJ5",
    "IGJ5IFBvb2wpIFRqCkVUClEKcQowLjc1IDAuOCAwLjg4IFJHCjAuOCB3CjQ2IDQ4OCBtCjU0OSA0ODggbApTClEKcQowLjkyIDAu",
    "OTQgMC45NyByZwo0NiA0NzAgNTAzIDE4IHJlCmYKUQpxCjAuMSAwLjIyIDAuMzggcmcKQlQKL0YyIDkuNSBUZgo1NCA0NzUgVGQK",
    "KFZhbHVlIFBvb2wpIFRqCkVUClEKcQowLjEgMC4yMiAwLjM4IHJnCkJUCi9GMiA5LjUgVGYKMjIxIDQ3NSBUZAooUGF5bWVudHMp",
    "IFRqCkVUClEKcQowLjEgMC4yMiAwLjM4IHJnCkJUCi9GMiA5LjUgVGYKMzAxIDQ3NSBUZAooVG90YWwgKFpFQykpIFRqCkVUClEK",
    "cQowLjEgMC4yMiAwLjM4IHJnCkJUCi9GMiA5LjUgVGYKNDIxIDQ3NSBUZAooVG90YWwgKHphdG9zaGkpKSBUagpFVApRCnEKMC4x",
    "MiAwLjEyIDAuMTIgcmcKQlQKL0YxIDkuNSBUZgo1NCA0NTcgVGQKKFRyYW5zcGFyZW50IChwMnBraCkpIFRqCkVUClEKcQowLjEy",
    "IDAuMTIgMC4xMiByZwpCVAovRjMgOSBUZgoyMjEgNDU3IFRkCigwKSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0Yz",
    "IDkgVGYKMzAxIDQ1NyBUZAooMC4wMDAwMDAwMCkgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMyA5IFRmCjQyMSA0",
    "NTcgVGQKKDApIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjEgOS41IFRmCjU0IDQzOSBUZAooU2FwbGluZykgVGoK",
    "RVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMyA5IFRmCjIyMSA0MzkgVGQKKDEpIFRqCkVUClEKcQowLjEyIDAuMTIgMC4x",
    "MiByZwpCVAovRjMgOSBUZgozMDEgNDM5IFRkCigwLjc1MDAwMDAwKSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0Yz",
    "IDkgVGYKNDIxIDQzOSBUZAooNzUwMDAwMDApIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjEgOS41IFRmCjU0IDQy",
    "MSBUZAooT3JjaGFyZCkgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMyA5IFRmCjIyMSA0MjEgVGQKKDApIFRqCkVU",
    "ClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjMgOSBUZgozMDEgNDIxIFRkCigwLjAwMDAwMDAwKSBUagpFVApRCnEKMC4xMiAw",
    "LjEyIDAuMTIgcmcKQlQKL0YzIDkgVGYKNDIxIDQyMSBUZAooMCkgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMSA5",
    "LjUgVGYKNTQgNDAzIFRkCihJcm9ud29vZCAoTlU2LjMpKSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YzIDkgVGYK",
    "MjIxIDQwMyBUZAooMCkgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMyA5IFRmCjMwMSA0MDMgVGQKKDAuMDAwMDAw",
    "MDApIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjMgOSBUZgo0MjEgNDAzIFRkCigwKSBUagpFVApRCnEKMC40NSAw",
    "LjUgMC41OCBSRwowLjggdwo0NiAzOTYgbQo1NDkgMzk2IGwKUwpRCnEKMC45NSAwLjk2IDAuOTggcmcKNDYgMzgwIDUwMyAxOCBy",
    "ZQpmClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjIgOS41IFRmCjU0IDM4NSBUZAooVE9UQUwpIFRqCkVUClEKcQowLjEyIDAu",
    "MTIgMC4xMiByZwpCVAovRjMgOSBUZgoyMjEgMzg1IFRkCigxKSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YzIDkg",
    "VGYKMzAxIDM4NSBUZAooMC43NTAwMDAwMCkgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMyA5IFRmCjQyMSAzODUg",
    "VGQKKDc1MDAwMDAwKSBUagpFVApRCnEKMC4xIDAuMjIgMC4zOCByZwpCVAovRjIgMTIgVGYKNDYgMzUyIFRkCigzLiBDb25maXJt",
    "ZWQgRG9uYXRpb25zKSBUagpFVApRCnEKMC43NSAwLjggMC44OCBSRwowLjggdwo0NiAzNDcgbQo1NDkgMzQ3IGwKUwpRCnEKMC4z",
    "MiAwLjM2IDAuNDIgcmcKQlQKL0YxIDguNSBUZgo0NiAzMzMgVGQKKE5vdGU6IENvbmZpcm1hdGlvbiBjb3VudHMgKENvbmYpIHJl",
    "ZmxlY3QgYSBzbmFwc2hvdCBtZWFzdXJlZCBhdCBlbmRfaGVpZ2h0IDEwMCBhbmQgZG8gbm90IHVwZGF0ZSkgVGoKRVQKUQpxCjAu",
    "MzIgMC4zNiAwLjQyIHJnCkJUCi9GMSA4LjUgVGYKNDYgMzIxLjUgVGQKKGF1dG9tYXRpY2FsbHkgYXMgbGF0ZXIgYmxvY2tzIGFy",
    "ZSBtaW5lZC4pIFRqCkVUClEKcQowLjk1IDAuOTYgMC45OCByZwo0NiAzMDMgNTAzIDE2IHJlCmYKUQpxCjAuMSAwLjIyIDAuMzgg",
    "cmcKQlQKL0YyIDguNSBUZgo1MiAzMDcgVGQKKCMxIHwgSGVpZ2h0IDI1IHwgQ29uZjogNzYgfCBQb29sOiBTYXBsaW5nIHwgT3V0",
    "ICMwIHwgMC43NTAwMDAwMCBaRUMgKDc1MDAwMDAwIHphdCkpIFRqCkVUClEKcQowLjI1IDAuMjUgMC4yNSByZwpCVAovRjIgOC41",
    "IFRmCjUyIDI4OSBUZAooVFhJRDopIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjMgOC4yIFRmCjg4IDI4OSBUZAoo",
    "MTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMSkgVGoKRVQKUQpx",
    "CjAuMTUgMC4xNSAwLjE1IHJnCkJUCi9GMSA4LjQgVGYKNTIgMjc2LjUgVGQKKERldGVjdGVkOiB0cnVlIHwgU2VuZGVyIElkZW50",
    "aWZpZWQ6IGZhbHNlIHwgQ2xhc3NpZmljYXRpb246IEluc3VmZmljaWVudCBpbmZvcm1hdGlvbiAvKSBUagpFVApRCnEKMC4xNSAw",
    "LjE1IDAuMTUgcmcKQlQKL0YxIDguNCBUZgo1MiAyNjUgVGQKKFVudmVyaWZpYWJsZSkgVGoKRVQKUQpxCjAuMTggMC4yNCAwLjMy",
    "IHJnCkJUCi9GMSA4LjIgVGYKNTIgMjUzLjUgVGQKKFZlcmlmaWNhdGlvbjogQ3J5cHRvZ3JhcGhpY2FsbHkgVmVyaWZpZWQgUmVj",
    "ZWlwdCAoU2hpZWxkZWQgVW52ZXJpZmlhYmxlIE9yaWdpbikgfCBSaXNrOikgVGoKRVQKUQpxCjAuMTggMC4yNCAwLjMyIHJnCkJU",
    "Ci9GMSA4LjIgVGYKNTIgMjQyIFRkCihJbnN1ZmZpY2llbnQgb24tY2hhaW4gdmlzaWJpbGl0eSBmb3IgYXV0b21hdGVkIHJpc2sg",
    "c2NyZWVuaW5nKSBUagpFVApRCnEKMC4zMiAwLjM0IDAuMzggcmcKQlQKL0YxIDguMiBUZgo1MiAyMzAuNSBUZAooTGltaXRhdGlv",
    "bnM6IFNhcGxpbmcgc2hpZWxkZWQgdHJhbnNhY3Rpb246IHNlbmRlciBhZGRyZXNzIGFuZCBmdW5kaW5nIG9yaWdpbiBhcmUpIFRq",
    "CkVUClEKcQowLjMyIDAuMzQgMC4zOCByZwpCVAovRjEgOC4yIFRmCjUyIDIxOSBUZAooY3J5cHRvZ3JhcGhpY2FsbHkgaGlkZGVu",
    "IG9uLWNoYWluIGFuZCBjYW5ub3QgYmUgdmVyaWZpZWQgZnJvbSBhIHZpZXdpbmcga2V5LikgVGoKRVQKUQpxCjAuMjIgMC4yNSAw",
    "LjMgcmcKQlQKL0YxIDguMiBUZgo1MiAyMDcuNSBUZAooTWVtbyBTdGF0dXM6IGVtcHR5KSBUagpFVApRCnEKMC4xIDAuMjIgMC4z",
    "OCByZwpCVAovRjIgMTIgVGYKNDYgMTgyIFRkCig0LiBNZXRob2RvbG9neSAmIENyeXB0b2dyYXBoaWMgTGltaXRhdGlvbnMpIFRq",
    "CkVUClEKcQowLjc1IDAuOCAwLjg4IFJHCjAuOCB3CjQ2IDE3NyBtCjU0OSAxNzcgbApTClEKcQowLjE1IDAuMTUgMC4xNSByZwpC",
    "VAovRjIgOS41IFRmCjQ2IDE2MyBUZAooVmVyaWZpY2F0aW9uIFNjb3BlKSBUagpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQK",
    "L0YxIDkgVGYKNDYgMTUwIFRkCihBbGwgc2hpZWxkZWQgbm90ZXMgYWNyb3NzIFNhcGxpbmcsIE9yY2hhcmQsIGFuZCBJcm9ud29v",
    "ZCAoTlU2LjMpIHdlcmUgZGV0ZWN0ZWQgbG9jYWxseSB2aWEpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBU",
    "Zgo0NiAxMzcuNSBUZAoodHJpYWwgZGVjcnlwdGlvbiB1c2luZyBhIHJlYWQtb25seSBVbmlmaWVkIEluY29taW5nIFZpZXdpbmcg",
    "S2V5IChVSVZLKS4gVHJhbnNwYXJlbnQgZXh0ZXJuYWwpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBUZgo0",
    "NiAxMjUgVGQKKHAycGtoIHJlY2VpdmluZyBhZGRyZXNzZXMgKG0vNDQnLzEzMycvYWNjb3VudCcvMC9pKSB3ZXJlIGRlcml2ZWQg",
    "bG9jYWxseSBpbiBjb25zZWN1dGl2ZSkgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9GMSA5IFRmCjQ2IDExMi41IFRk",
    "CihkeW5hbWljIGdhcC1saW1pdCBiYXRjaGVzIGFuZCBxdWVyaWVkIGFnYWluc3QgdGhlIGxvY2FsIFphaW5vIGdSUEMgaW5kZXhl",
    "ciB1bnRpbCBhIGZ1bGwgZW1wdHkpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBUZgo0NiAxMDAgVGQKKGJh",
    "dGNoIHdhcyBvYnNlcnZlZC4gTm8gc2VlZCBwaHJhc2Ugb3Igc3BlbmRpbmcga2V5IHdhcyBldmVyIHJlcXVlc3RlZCwgYW5kIG5v",
    "IHZpZXdpbmcga2V5KSBUagpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQKL0YxIDkgVGYKNDYgODcuNSBUZAoobWF0ZXJpYWwg",
    "d2FzIGxvZ2dlZCwgcGVyc2lzdGVkIGluIFNRTGl0ZSwgb3IgdHJhbnNtaXR0ZWQgb3ZlciBhbnkgbmV0d29yay4pIFRqCkVUClEK",
    "cQowLjgyIDAuODQgMC44OCBSRwowLjUgdwo0NiA0MCBtCjU0OSA0MCBsClMKMC40MiAwLjQ1IDAuNSByZwpCVAovRjEgOCBUZgo0",
    "NiAyOCBUZAooWmVjQXVkaXQgTG9jYWwtRmlyc3QgVmVyaWZpYWJsZSBEb25hdGlvbiBBdWRpdCBSZXBvcnQgIHwgIFBhZ2UgMSBv",
    "ZiAyKSBUagpFVApRCmVuZHN0cmVhbQplbmRvYmoKCjggMCBvYmoKPDwKICAvVHlwZSAvUGFnZQogIC9NZWRpYUJveCBbMCAwIDU5",
    "NSA4NDJdCiAgL1BhcmVudCAyIDAgUgogIC9Db250ZW50cyA5IDAgUgogIC9SZXNvdXJjZXMgPDwKICAgIC9Gb250IDw8CiAgICAg",
    "IC9GMSAzIDAgUgogICAgICAvRjIgNCAwIFIKICAgICAgL0YzIDUgMCBSCiAgICA+PgogID4+Cj4+CmVuZG9iagoKOSAwIG9iago8",
    "PAogIC9MZW5ndGggNjcwNAo+PgpzdHJlYW0KcQowLjE1IDAuMTUgMC4xNSByZwpCVAovRjIgOS41IFRmCjQ2IDc5NCBUZAooQ3J5",
    "cHRvZ3JhcGhpYyBJbnRlZ3JpdHkgdnMuIERhdGEgQ29tcGxldGVuZXNzKSBUagpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQK",
    "L0YxIDkgVGYKNDYgNzgxIFRkCihDcnlwdG9ncmFwaGljIEludGVncml0eTogVGhlIEVkMjU1MTkgc2lnbmF0dXJlcyBhbmQgU0hB",
    "LTI1NiBkaWdlc3RzIFwocGF5bG9hZF9zaGEyNTYsKSBUagpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQKL0YxIDkgVGYKNDYg",
    "NzY4LjUgVGQKKGNzdl9zaGEyNTYsIGFuZCBidW5kbGVfbWFuaWZlc3QucGF5bG9hZC5wZGZfc2hhMjU2XCkgcHJvdmUgb25seSB0",
    "aGF0IGF1ZGl0X3JlcG9ydC5qc29uLCkgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9GMSA5IFRmCjQ2IDc1NiBUZAoo",
    "YXVkaXRfcmVwb3J0LmNzdiwgYW5kIGF1ZGl0X3JlcG9ydC5wZGYgaGF2ZSBub3QgYmVlbiBhbHRlcmVkIHNpbmNlIHRoZXkgd2Vy",
    "ZSBzaWduZWQgYnkgdGhlKSBUagpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQKL0YxIDkgVGYKNDYgNzQzLjUgVGQKKGhvbGRl",
    "ciBvZiB0aGUgRWQyNTUxOSBzaWduaW5nIGtleS4gQSBWQUxJRCB2ZXJpZmljYXRpb24gcmVzdWx0IGNvbmZpcm1zIHRhbXBlci1l",
    "dmlkZW5jZSBvZiB0aGUpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBUZgo0NiA3MzEgVGQKKGV4cG9ydGVk",
    "IGFydGlmYWN0cywgbm90IGluZGVwZW5kZW50IGJsb2NrY2hhaW4gYXR0ZXN0YXRpb24uKSBUagpFVApRCnEKMC4xOCAwLjE4IDAu",
    "MTggcmcKQlQKL0YxIDkgVGYKNDYgNzE0LjUgVGQKKERhdGEgQ29tcGxldGVuZXNzOiBUaGUgc2lnbmF0dXJlIGRvZXMgbm90IGJ5",
    "IGl0c2VsZiBwcm92ZSB0aGF0IGFsbCBoaXN0b3JpY2FsIGRvbmF0aW9ucyB0byB0aGUpIFRqCkVUClEKcQowLjE4IDAuMTggMC4x",
    "OCByZwpCVAovRjEgOSBUZgo0NiA3MDIgVGQKKHdhbGxldCBhcmUgaW5jbHVkZWQuIENvbXBsZXRlbmVzcyBkZXBlbmRzIG9uIHNj",
    "YW5uaW5nIGZyb20gdGhlIHRydWUgd2FsbGV0IGNyZWF0aW9uIChiaXJ0aGRheSkpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCBy",
    "ZwpCVAovRjEgOSBUZgo0NiA2ODkuNSBUZAooaGVpZ2h0IHRocm91Z2ggdGhlIHRhcmdldCBlbmQgaGVpZ2h0IChzZWUgbWV0YWRh",
    "dGEuc2Nhbm5lZF9oZWlnaHRfcmFuZ2UpIHVzaW5nIGEgdHJ1c3R3b3J0aHksKSBUagpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcK",
    "QlQKL0YxIDkgVGYKNDYgNjc3IFRkCihmdWxseSBzeW5jZWQgWmFpbm8gaW5kZXhlciwgYW5kIG9uIGFsbCB0cmFuc3BhcmVudCBy",
    "ZWNlaXB0cyBvY2N1cnJpbmcgd2l0aGluIGNvbnNlY3V0aXZlKSBUagpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQKL0YxIDkg",
    "VGYKNDYgNjY0LjUgVGQKKGR5bmFtaWMgZ2FwLWxpbWl0IGJhdGNoZXMgXChtZXRhZGF0YS50cmFuc3BhcmVudF9nYXBfbGltaXQg",
    "cmVmbGVjdHMgdGhlIG1pbmltdW0gZWZmZWN0aXZlIGdhcCkgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9GMSA5IFRm",
    "CjQ2IDY1MiBUZAoobGltaXQgYWNyb3NzIGFsbCBjb3ZlcmVkIGhlaWdodHMsIHdoaWxlIGxhdGVzdF9zY2FuX3J1bl9pZCBhbmQg",
    "bGF0ZXN0X3NjYW5fYXRfdXRjIHJlZmVyIHRvIHRoZSkgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9GMSA5IFRmCjQ2",
    "IDYzOS41IFRkCihsYXRlc3Qgc2NhbiBydW4gY292ZXJpbmcgZW5kX2hlaWdodFwpLiBFeHBvcnQgZmFpbHMgY2xvc2VkIGlmIGFu",
    "eSBzdG9yZWQgZG9uYXRpb24gZmFsbHMgb3V0c2lkZSkgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9GMSA5IFRmCjQ2",
    "IDYyNyBUZAoobWV0YWRhdGEuc2Nhbm5lZF9yYW5nZXMuIFdoZW4gcHJlc2VudCwgbWV0YWRhdGEubWlzc2luZ19wcmV2X2hhc2hf",
    "b3ZlcnJpZGUgcmVwb3J0cyB0b3RhbHMpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBUZgo0NiA2MTQuNSBU",
    "ZAooYWNyb3NzIHJlY29yZGVkIHN1cnZpdmluZyBzY2FuIHJ1bnMgY29udHJpYnV0aW5nIHRvIGNvdmVyZWQgaGVpZ2h0IGludGVy",
    "dmFscyBcKGNvdW50cyBtYXkgc3RpbGwpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBUZgo0NiA2MDIgVGQK",
    "KHJlZmxlY3Qgb3ZlcmxhcHBpbmcgcmVzY2Fuc1wpLCB3aGlsZSB1bnJlY29yZGVkX3NjYW5fcnVucyBkaXNjbG9zZXMgY29udHJp",
    "YnV0aW5nIHJ1bnMgbGFja2luZykgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9GMSA5IFRmCjQ2IDU4OS41IFRkCihy",
    "ZWNvcmRlZCBvdmVycmlkZSBtZXRhZGF0YSBcKG9taXR0aW5nIG1pc3NpbmdfcHJldl9oYXNoX292ZXJyaWRlIG1lYW5zIG5vIGNv",
    "bnRyaWJ1dGluZyBydW4pIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBUZgo0NiA1NzcgVGQKKHJlY29yZGVk",
    "IG92ZXJyaWRlIG1ldGFkYXRhLCBuZXZlciB0aGF0IHRoZSBvdmVycmlkZSB3YXMgdW51c2VkXCkuKSBUagpFVApRCnEKMC4xNSAw",
    "LjE1IDAuMTUgcmcKQlQKL0YyIDkuNSBUZgo0NiA1NjAuNSBUZAooU2hpZWxkZWQgUG9vbCBQcml2YWN5IExpbWl0YXRpb25zKSBU",
    "agpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQKL0YxIDkgVGYKNDYgNTQ3LjUgVGQKKFpjYXNoIHNoaWVsZGVkIHBvb2xzIChT",
    "YXBsaW5nLCBPcmNoYXJkLCBhbmQgSXJvbndvb2QpIGNyeXB0b2dyYXBoaWNhbGx5IGNvbmNlYWwgc2VuZGVyKSBUagpFVApRCnEK",
    "MC4xOCAwLjE4IDAuMTggcmcKQlQKL0YxIDkgVGYKNDYgNTM1IFRkCihhZGRyZXNzZXMgYW5kIGZ1bmRpbmcgcHJvdmVuYW5jZSBv",
    "bi1jaGFpbi4gQW4gSW5jb21pbmcgVmlld2luZyBLZXkgcHJvdmVzIHJlY2VpcHQgb2YgY29uZmlybWVkKSBUagpFVApRCnEKMC4x",
    "OCAwLjE4IDAuMTggcmcKQlQKL0YxIDkgVGYKNDYgNTIyLjUgVGQKKGZ1bmRzIGFuZCBleGFjdCBhbW91bnRzLCBidXQgY2Fubm90",
    "IGNyeXB0b2dyYXBoaWNhbGx5IGlkZW50aWZ5IHRoZSBzZW5kZXIgb3Igc291cmNlIHBvb2wgZm9yKSBUagpFVApRCnEKMC4xOCAw",
    "LjE4IDAuMTggcmcKQlQKL0YxIDkgVGYKNDYgNTEwIFRkCihzaGllbGRlZCB0cmFuc2FjdGlvbnMgb3Igc2hpZWxkZWQtdG8tdHJh",
    "bnNwYXJlbnQgZGVzaGllbGRpbmcgb3V0cHV0cy4gU3VjaCB0cmFuc2FjdGlvbnMgYXJlKSBUagpFVApRCnEKMC4xOCAwLjE4IDAu",
    "MTggcmcKQlQKL0YxIDkgVGYKNDYgNDk3LjUgVGQKKGV4cGxpY2l0bHkgbGFiZWxlZCBhcyAnSW5zdWZmaWNpZW50IGluZm9ybWF0",
    "aW9uIC8gVW52ZXJpZmlhYmxlJyB3aXRoIHNlbmRlcl9pZGVudGlmaWVkIHNldCB0bykgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4",
    "IHJnCkJUCi9GMSA5IFRmCjQ2IDQ4NSBUZAooZmFsc2UuIEFueSBkZWNyeXB0ZWQgbWVtbyB0ZXh0IGlzIHNlbGYtZGVjbGFyZWQg",
    "ZnJlZSB0ZXh0IGZyb20gdGhlIHNlbmRlciBcKG5vdCBjcnlwdG9ncmFwaGljKSBUagpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcK",
    "QlQKL0YxIDkgVGYKNDYgNDcyLjUgVGQKKHByb29mIG9mIGlkZW50aXR5XCkgYW5kIGlzIHJlZGFjdGVkIGJ5IGRlZmF1bHQgdW5s",
    "ZXNzIC0taW5jbHVkZS1tZW1vcyBpcyBleHBsaWNpdGx5IGVuYWJsZWQuKSBUagpFVApRCnEKMC4xNSAwLjE1IDAuMTUgcmcKQlQK",
    "L0YyIDkuNSBUZgo0NiA0NTYgVGQKKENsYXNzaWZpY2F0aW9uIERlZmluaXRpb25zKSBUagpFVApRCnEKMC4yMiAwLjIyIDAuMjIg",
    "cmcKQlQKL0YxIDguNSBUZgo0NiA0NDMgVGQKKC0gTm8gYXV0b21hdGVkIHJpc2sgZmxhZ3MgdHJpZ2dlcmVkIChub3QgYW4gQU1M",
    "L2NvbXBsaWFuY2UgY2xlYXJhbmNlKTogT2JzZXJ2YWJsZSB0cmFuc3BhcmVudCkgVGoKRVQKUQpxCjAuMjIgMC4yMiAwLjIyIHJn",
    "CkJUCi9GMSA4LjUgVGYKNDYgNDMxLjUgVGQKKGlucHV0cyBvciBjb2luYmFzZSBvcmlnaW5zIHdlcmUgaW5zcGVjdGVkIHdpdGgg",
    "bm8gYXV0b21hdGVkIHJpc2sgZmxhZ3MgdHJpZ2dlcmVkIGluIGxvY2FsKSBUagpFVApRCnEKMC4yMiAwLjIyIDAuMjIgcmcKQlQK",
    "L0YxIDguNSBUZgo0NiA0MjAgVGQKKHZlcmlmaWNhdGlvbiBzY29wZS4gVGhpcyBpcyBOT1QgYW4gQU1MLCBLWUMsIG9yIGxlZ2Fs",
    "IGNvbXBsaWFuY2UgY2xlYXJhbmNlLCBhbmQgcmVhbC13b3JsZCkgVGoKRVQKUQpxCjAuMjIgMC4yMiAwLjIyIHJnCkJUCi9GMSA4",
    "LjUgVGYKNDYgNDA4LjUgVGQKKGlkZW50aXR5IGNhbm5vdCBiZSBlc3RhYmxpc2hlZCBmcm9tIGNoYWluIGRhdGEgYWxvbmUuKSBU",
    "agpFVApRCnEKMC4yMiAwLjIyIDAuMjIgcmcKQlQKL0YxIDguNSBUZgo0NiAzOTMgVGQKKC0gUG90ZW50aWFsIHJpc2sgaW5kaWNh",
    "dG9ycyBkZXRlY3RlZDogT2JzZXJ2YWJsZSBvbi1jaGFpbiBkYXRhIHRyaWdnZXJlZCBhIGxvY2FsbHkgY29uZmlndXJlZCkgVGoK",
    "RVQKUQpxCjAuMjIgMC4yMiAwLjIyIHJnCkJUCi9GMSA4LjUgVGYKNDYgMzgxLjUgVGQKKHJldmlldyBpbmRpY2F0b3IgcmVxdWly",
    "aW5nIG1hbnVhbCBjb21wbGlhbmNlIGZvbGxvdy11cC4pIFRqCkVUClEKcQowLjIyIDAuMjIgMC4yMiByZwpCVAovRjEgOC41IFRm",
    "CjQ2IDM2NiBUZAooLSBIaWdoLXJpc2sgYXNzb2NpYXRpb24gZGV0ZWN0ZWQ6IE9ic2VydmFibGUgdHJhbnNwYXJlbnQgaW5wdXQg",
    "ZGF0YSBtYXRjaGVkIGEgdmVyaWZpZWQgaGlnaC1yaXNrKSBUagpFVApRCnEKMC4yMiAwLjIyIDAuMjIgcmcKQlQKL0YxIDguNSBU",
    "Zgo0NiAzNTQuNSBUZAooaW5kaWNhdG9yIHVuZGVyIGxvY2FsIHNjcmVlbmluZyBydWxlcy4pIFRqCkVUClEKcQowLjIyIDAuMjIg",
    "MC4yMiByZwpCVAovRjEgOC41IFRmCjQ2IDMzOSBUZAooLSBJbnN1ZmZpY2llbnQgaW5mb3JtYXRpb24gLyBVbnZlcmlmaWFibGU6",
    "IFNlbmRlciBhZGRyZXNzIG9yIGZ1bmRpbmcgcHJvdmVuYW5jZSBpcykgVGoKRVQKUQpxCjAuMjIgMC4yMiAwLjIyIHJnCkJUCi9G",
    "MSA4LjUgVGYKNDYgMzI3LjUgVGQKKGNyeXB0b2dyYXBoaWNhbGx5IGhpZGRlbiBcKGUuZy4sIFNhcGxpbmcsIE9yY2hhcmQsIEly",
    "b253b29kLCBvciBzaGllbGRlZC1mdW5kZWQgdHJhbnNwYXJlbnQpIFRqCkVUClEKcQowLjIyIDAuMjIgMC4yMiByZwpCVAovRjEg",
    "OC41IFRmCjQ2IDMxNiBUZAoob3V0cHV0XCkgYW5kIGNhbm5vdCBiZSB2ZXJpZmllZCBmcm9tIHZpZXdpbmcga2V5cyBhbG9uZS4p",
    "IFRqCkVUClEKcQowLjEgMC4yMiAwLjM4IHJnCkJUCi9GMiAxMiBUZgo0NiAyOTIuNSBUZAooNS4gQ3J5cHRvZ3JhcGhpYyBJbnRl",
    "Z3JpdHkgJiBFZDI1NTE5IFNpZ25hdHVyZSkgVGoKRVQKUQpxCjAuNzUgMC44IDAuODggUkcKMC44IHcKNDYgMjg3LjUgbQo1NDkg",
    "Mjg3LjUgbApTClEKcQowLjIgMC4yIDAuMiByZwpCVAovRjIgOS41IFRmCjQ2IDI3My41IFRkCihTaWduYXR1cmUgQWxnb3JpdGht",
    "OikgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMSA5IFRmCjE5MSAyNzMuNSBUZAooRWQyNTUxOSkgVGoKRVQKUQpx",
    "CjAuMiAwLjIgMC4yIHJnCkJUCi9GMiA5LjUgVGYKNDYgMjU5LjUgVGQKKFB1YmxpYyBLZXkgKEVkMjU1MTkpOikgVGoKRVQKUQpx",
    "CjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMyA5IFRmCjE5MSAyNTkuNSBUZAooNjJhNjExYjQ3MmQ4OWIwZTVmYzkzYzA2OWI5Zjcw",
    "MGI0YzU1MmQ1NWJjMGU4N2I1NjAwOGVmMTdiNmIyYmViZSkgVGoKRVQKUQpxCjAuMiAwLjIgMC4yIHJnCkJUCi9GMiA5LjUgVGYK",
    "NDYgMjQ1LjUgVGQKKFBheWxvYWQgU0hBLTI1NjopIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjMgOSBUZgoxOTEg",
    "MjQ1LjUgVGQKKGE5MmFhMWNjMDU1ZGU3ZjcxNmMxNmE0NzQ0ZDEzZWZkNTRlNWMyZDc5NjYyNjNiYjZlODcyODQ5N2M3YzU5NmQp",
    "IFRqCkVUClEKcQowLjIgMC4yIDAuMiByZwpCVAovRjIgOS41IFRmCjQ2IDIzMS41IFRkCihDU1YgU0hBLTI1NjopIFRqCkVUClEK",
    "cQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjMgOSBUZgoxOTEgMjMxLjUgVGQKKDI4NmQxOGM3YzRiN2FkZTdiZjg5YTg3OGU0NjE0",
    "Y2I2MjgxN2VkZmFjOGI5MTc3ZDQ3YzEwZWQwMGI2MzU2NGMpIFRqCkVUClEKcQowLjIgMC4yIDAuMiByZwpCVAovRjIgOS41IFRm",
    "CjQ2IDIxNy41IFRkCihTaWduYXR1cmUgKGhleCk6KSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YzIDguNSBUZgox",
    "OTEgMjE3LjUgVGQKKDY0YTYxN2QwMzgwNzVmOThkMTE0MTAwZmY3OTE3ZDYxMjAxMjBjNTMwNzMyNDU4OGE5NjNhZTRkNjUzOTg4",
    "ZDMpIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjMgOC41IFRmCjE5MSAyMDUuNSBUZAooNWQwMmFmYzZlYzNiNjIz",
    "MGY0N2RjMGYwNmRiN2UzNThmZjhiZjllNmNjZGMyMDhlOTFmZDNkYjE2MjUxYzUwYSkgVGoKRVQKUQpxCjAuMSAwLjIyIDAuMzgg",
    "cmcKQlQKL0YzIDguNSBUZgo0NiAxODcuNSBUZAooVG8gdmVyaWZ5IHRoaXMgcmVwb3J0IG9mZmxpbmUsIHJ1bjogemVjYXVkaXQg",
    "dmVyaWZ5LXJlcG9ydCAtLXJlcG9ydCkgVGoKRVQKUQpxCjAuMSAwLjIyIDAuMzggcmcKQlQKL0YzIDguNSBUZgo0NiAxNzUuNSBU",
    "ZAooLi9yZXBvcnRzX291dC9hdWRpdF9yZXBvcnQuanNvbikgVGoKRVQKUQpxCjAuODIgMC44NCAwLjg4IFJHCjAuNSB3CjQ2IDQw",
    "IG0KNTQ5IDQwIGwKUwowLjQyIDAuNDUgMC41IHJnCkJUCi9GMSA4IFRmCjQ2IDI4IFRkCihaZWNBdWRpdCBMb2NhbC1GaXJzdCBW",
    "ZXJpZmlhYmxlIERvbmF0aW9uIEF1ZGl0IFJlcG9ydCAgfCAgUGFnZSAyIG9mIDIpIFRqCkVUClEKZW5kc3RyZWFtCmVuZG9iagoK",
    "eHJlZgowIDEwCjAwMDAwMDAwMDAgNjU1MzUgZg0KMDAwMDAwMDAxNiAwMDAwMCBuDQowMDAwMDAwMDcwIDAwMDAwIG4NCjAwMDAw",
    "MDAxNDAgMDAwMDAgbg0KMDAwMDAwMDIxNyAwMDAwMCBuDQowMDAwMDAwMjk5IDAwMDAwIG4NCjAwMDAwMDAzNzQgMDAwMDAgbg0K",
    "MDAwMDAwMDU1OSAwMDAwMCBuDQowMDAwMDA3OTA2IDAwMDAwIG4NCjAwMDAwMDgwOTEgMDAwMDAgbg0KdHJhaWxlcgo8PAogIC9T",
    "aXplIDEwCiAgL1Jvb3QgMSAwIFIKPj4Kc3RhcnR4cmVmCjE0ODUwCiUlRU9G"
  ].join("");
  const pdfBytes = new Uint8Array(Buffer.from(pdfBase64, "base64"));

  const res = await api.verifyAuditBundle({
    jsonBytes: enc.encode(jsonText),
    csvBytes: enc.encode(csvText),
    pdfBytes,
    expectedPubkeyText: pubkeyHex
  });
  assert.equal(res.valid, true, "real Rust-exported 1.1.0 bundle with pool_coverage must verify");
  assert.equal(res.statusCode, "VALID_PINNED");
  assert.ok(hasCheck(res, "Pool Coverage Consistency", "PASS"));
  assert.ok(hasCheck(res, "PDF Integrity (Schema 1.1.0)", "PASS") || res.checks.some((c) => c.status === "PASS" && /pdf/i.test(c.name)));

  // Verify DOM rendering displays populated pool_coverage statuses honestly.
  await api.renderResults(res);
  const metaText = byId.get("metadata-grid").textContent;
  assert.ok(metaText.includes("T:scanned S:partial O:not_scanned I:not_scanned"), `unexpected meta text: ${metaText}`);

  // Tampering metadata.pool_coverage status must fail closed.
  const tamperedStatus = jsonText.replace('"status": "partial"', '"status": "scanned"');
  assert.notEqual(tamperedStatus, jsonText);
  const resBadStatus = await api.verifyAuditBundle({
    jsonBytes: enc.encode(tamperedStatus),
    csvBytes: enc.encode(csvText),
    pdfBytes,
    expectedPubkeyText: pubkeyHex
  });
  assert.equal(resBadStatus.valid, false, "tampered pool_coverage status must fail");

  // Tampering metadata.pool_coverage scanned_ranges must fail closed.
  const tamperedRanges = jsonText.replace('"1..=50"', '"1..=60"');
  assert.notEqual(tamperedRanges, jsonText);
  const resBadRanges = await api.verifyAuditBundle({
    jsonBytes: enc.encode(tamperedRanges),
    csvBytes: enc.encode(csvText),
    pdfBytes,
    expectedPubkeyText: pubkeyHex
  });
  assert.equal(resBadRanges.valid, false, "tampered pool_coverage scanned_ranges must fail");
});

test("issue8_issue22_golden_rust_exported_1_2_0_clean_and_warned", async () => {
  const { api, byId } = loadVerifierSandbox();
  const enc = new TextEncoder();

  // Real Rust-exported clean schema 1.2.0 bundle.
  const cleanPub = "f9d19f8712b5448ec3555c15e3cd549b4befd5aaebd16803d167ca877fb8eb13";
  const cleanJson = "{\n  \"metadata\": {\n    \"tool_name\": \"zecaudit\",\n    \"tool_version\": \"0.3.0\",\n    \"report_schema_version\": \"1.2.0\",\n    \"report_id\": \"zecaudit-89aefb19-4174-497e-90b4-a42c2f0f552d\",\n    \"signing_key_fingerprint\": \"56790c54bfe3c74b\",\n    \"network\": \"regtest\",\n    \"start_height\": 1,\n    \"end_height\": 100,\n    \"scanned_height_range\": \"1..=100\",\n    \"scanned_ranges\": [\n      \"1..=100\"\n    ],\n    \"unscanned_gaps\": [],\n    \"coverage_complete\": true,\n    \"min_confirmations_applied\": 1,\n    \"excluded_unconfirmed_count\": 0,\n    \"end_block_hash\": \"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\",\n    \"transparent_gap_limit\": 20,\n    \"latest_scan_run_id\": 1,\n    \"latest_scan_at_utc\": \"2023-11-14T22:13:20Z\",\n    \"total_scan_runs\": 1,\n    \"memos_included\": false,\n    \"generated_at_utc\": \"2026-12-22T21:28:54Z\",\n    \"pool_coverage\": {\n      \"transparent\": {\n        \"status\": \"scanned\",\n        \"scanned_ranges\": [\n          \"1..=100\"\n        ]\n      },\n      \"sapling\": {\n        \"status\": \"scanned\",\n        \"scanned_ranges\": [\n          \"1..=100\"\n        ]\n      },\n      \"orchard\": {\n        \"status\": \"scanned\",\n        \"scanned_ranges\": [\n          \"1..=100\"\n        ]\n      },\n      \"ironwood\": {\n        \"status\": \"scanned\",\n        \"scanned_ranges\": [\n          \"1..=100\"\n        ]\n      }\n    },\n    \"missing_prev_hash_override\": {\n      \"used\": false,\n      \"affected_scan_runs\": 0,\n      \"missing_prev_hash_blocks\": 0\n    },\n    \"scan_integrity\": {\n      \"quarantine\": {\n        \"transparent_stream_incomplete\": false,\n        \"quarantined_txs\": 0,\n        \"affected_scan_runs\": 0\n      },\n      \"sapling_activation_override\": {\n        \"used\": false,\n        \"affected_scan_runs\": 0\n      }\n    }\n  },\n  \"methodology_and_limitations\": {\n    \"verification_scope\": \"All shielded notes across Sapling, Orchard, and Ironwood (NU6.3) were detected locally via trial decryption using a read-only Unified Incoming Viewing Key (UIVK). Transparent external p2pkh receiving addresses (m/44'/133'/account'/0/i) were derived locally in consecutive dynamic gap-limit batches and queried against the local Zaino gRPC indexer until a full empty batch was observed. No seed phrase or spending key was ever requested, and no viewing key material was logged, persisted in SQLite, or transmitted over any network.\",\n    \"cryptographic_integrity\": \"Cryptographic Integrity: The Ed25519 signatures and SHA-256 digests (payload_sha256, csv_sha256, and bundle_manifest.payload.pdf_sha256) prove only that audit_report.json, audit_report.csv, and audit_report.pdf have not been altered since they were signed by the holder of the Ed25519 signing key. A VALID verification result confirms tamper-evidence of the exported artifacts, not independent blockchain attestation.\",\n    \"data_completeness\": \"Data Completeness: The signature does not by itself prove that all historical donations to the wallet are included. Completeness depends on scanning from the true wallet creation (birthday) height through the target end height (see metadata.scanned_height_range) using a trustworthy, fully synced Zaino indexer, and on all transparent receipts occurring within consecutive dynamic gap-limit batches (metadata.transparent_gap_limit reflects the minimum effective gap limit across all covered heights, while latest_scan_run_id and latest_scan_at_utc refer to the latest scan run covering end_height). Export fails closed if any stored donation falls outside metadata.scanned_ranges. When present, metadata.missing_prev_hash_override reports totals across recorded surviving scan runs contributing to covered height intervals (counts may still reflect overlapping rescans), while unrecorded_scan_runs discloses contributing runs lacking recorded override metadata (omitting missing_prev_hash_override means no contributing run recorded override metadata, never that the override was unused). When present, metadata.scan_integrity aggregates transparent quarantine counts/ranges and Sapling activation override provenance across recorded surviving scan runs contributing to covered height intervals (omitting metadata.scan_integrity or reporting unrecorded_scan_runs > 0 means scan integrity was not fully recorded, never that no quarantine or override occurred).\",\n    \"shielded_pool_limitations\": \"Zcash shielded pools (Sapling, Orchard, and Ironwood) cryptographically conceal sender addresses and funding provenance on-chain. An Incoming Viewing Key proves receipt of confirmed funds and exact amounts, but cannot cryptographically identify the sender or source pool for shielded transactions or shielded-to-transparent deshielding outputs. Such transactions are explicitly labeled as 'Insufficient information / Unverifiable' with sender_identified set to false. Any decrypted memo text is self-declared free text from the sender (not cryptographic proof of identity) and is redacted by default unless --include-memos is explicitly enabled.\",\n    \"classification_definitions\": [\n      {\n        \"label\": \"No automated risk flags triggered (not an AML/compliance clearance)\",\n        \"meaning\": \"Observable transparent inputs or coinbase origins were inspected with no automated risk flags triggered in local verification scope. This is NOT an AML, KYC, or legal compliance clearance, and real-world identity cannot be established from chain data alone.\"\n      },\n      {\n        \"label\": \"Potential risk indicators detected\",\n        \"meaning\": \"Observable on-chain data triggered a locally configured review indicator requiring manual compliance follow-up.\"\n      },\n      {\n        \"label\": \"High-risk association detected\",\n        \"meaning\": \"Observable transparent input data matched a verified high-risk indicator under local screening rules.\"\n      },\n      {\n        \"label\": \"Insufficient information / Unverifiable\",\n        \"meaning\": \"Sender address or funding provenance is cryptographically hidden (e.g., Sapling, Orchard, Ironwood, or shielded-funded transparent output) and cannot be verified from viewing keys alone.\"\n      }\n    ]\n  },\n  \"summary\": {\n    \"transparent\": {\n      \"count\": 0,\n      \"total_zat\": 0,\n      \"total_zec\": \"0.00000000\"\n    },\n    \"sapling\": {\n      \"count\": 1,\n      \"total_zat\": 50000000,\n      \"total_zec\": \"0.50000000\"\n    },\n    \"orchard\": {\n      \"count\": 0,\n      \"total_zat\": 0,\n      \"total_zec\": \"0.00000000\"\n    },\n    \"ironwood\": {\n      \"count\": 0,\n      \"total_zat\": 0,\n      \"total_zec\": \"0.00000000\"\n    },\n    \"total\": {\n      \"count\": 1,\n      \"total_zat\": 50000000,\n      \"total_zec\": \"0.50000000\"\n    }\n  },\n  \"payments\": [\n    {\n      \"network\": \"regtest\",\n      \"txid\": \"2222222222222222222222222222222222222222222222222222222222222222\",\n      \"pool\": \"sapling\",\n      \"output_index\": 0,\n      \"amount_zat\": 50000000,\n      \"amount_zec\": \"0.50000000\",\n      \"block_height\": 50,\n      \"confirmations\": 51,\n      \"detected\": true,\n      \"sender_identified\": false,\n      \"verification_status\": \"Cryptographically Verified Receipt (Shielded Unverifiable Origin)\",\n      \"risk_assessment\": \"Insufficient on-chain visibility for automated risk screening\",\n      \"classification\": \"Insufficient information / Unverifiable\",\n      \"limitations\": \"Sapling shielded transaction: sender address and funding origin are cryptographically hidden on-chain and cannot be verified from a viewing key.\",\n      \"memo_status\": \"empty\",\n      \"memo\": null\n    }\n  ],\n  \"csv_sha256\": \"e22c512dfde56f36e868a970ac4494ec2ec7d8b419df254fdf62842125fab6ae\",\n  \"signature\": {\n    \"algorithm\": \"Ed25519\",\n    \"public_key_hex\": \"f9d19f8712b5448ec3555c15e3cd549b4befd5aaebd16803d167ca877fb8eb13\",\n    \"payload_sha256\": \"2e58c072d036b7d2b1228c5294079089623dab7eadb323b2ea576fca5f28bf13\",\n    \"signature_hex\": \"2a1261e482b6b77e98ed0c2dde12b1c87c996b1e08563aed71b75856b428135b16a34a83a3b34f87a9940ca35557eaf8f4cad2324d65bb12341aab295118640f\"\n  },\n  \"bundle_manifest\": {\n    \"payload\": {\n      \"bundle_schema_version\": \"1.2.0\",\n      \"report_id\": \"zecaudit-89aefb19-4174-497e-90b4-a42c2f0f552d\",\n      \"signing_key_fingerprint\": \"56790c54bfe3c74b\",\n      \"report_payload_sha256\": \"2e58c072d036b7d2b1228c5294079089623dab7eadb323b2ea576fca5f28bf13\",\n      \"report_signature_hex\": \"2a1261e482b6b77e98ed0c2dde12b1c87c996b1e08563aed71b75856b428135b16a34a83a3b34f87a9940ca35557eaf8f4cad2324d65bb12341aab295118640f\",\n      \"csv_sha256\": \"e22c512dfde56f36e868a970ac4494ec2ec7d8b419df254fdf62842125fab6ae\",\n      \"csv_bytes\": 621,\n      \"pdf_sha256\": \"1a92b2f7daacc6c2e621f3739657f13a90ccb18b391378023986a8c17e48a21c\",\n      \"pdf_bytes\": 15887\n    },\n    \"signature\": {\n      \"algorithm\": \"Ed25519\",\n      \"public_key_hex\": \"f9d19f8712b5448ec3555c15e3cd549b4befd5aaebd16803d167ca877fb8eb13\",\n      \"payload_sha256\": \"8d6b50c47db05ae1fc698be19ef982ef34de1ac9f14eaa24475380ff0d3e2f60\",\n      \"signature_hex\": \"3fa7ea68d24cff00b944b5ec06f34ff9ab95b0164ed5b9372a1b12341d0d6cac2c214cf976f69f4488c59adfd424a698f7a75eacf469cf38781ce759befeaf0f\"\n    }\n  }\n}\n";
  const cleanCsv = "network,block_height,confirmations,txid,pool,output_index,amount_zat,amount_zec,detected,sender_identified,verification_status,risk_assessment,classification,limitations,memo_status\nregtest,50,51,2222222222222222222222222222222222222222222222222222222222222222,sapling,0,50000000,0.50000000,true,false,Cryptographically Verified Receipt (Shielded Unverifiable Origin),Insufficient on-chain visibility for automated risk screening,Insufficient information / Unverifiable,Sapling shielded transaction: sender address and funding origin are cryptographically hidden on-chain and cannot be verified from a viewing key.,empty\n";
  const cleanPdf = new Uint8Array(Buffer.from([
    "JVBERi0xLjcKJYCAgIAKCjEgMCBvYmoKPDwKICAvVHlwZSAvQ2F0YWxvZwogIC9QYWdlcyAyIDAgUgo+PgplbmRvYmoKCjIg",
    "MCBvYmoKPDwKICAvVHlwZSAvUGFnZXMKICAvS2lkcyBbNiAwIFIgOCAwIFJdCiAgL0NvdW50IDIKPj4KZW5kb2JqCgozIDAg",
    "b2JqCjw8CiAgL1R5cGUgL0ZvbnQKICAvU3VidHlwZSAvVHlwZTEKICAvQmFzZUZvbnQgL0hlbHZldGljYQo+PgplbmRvYmoK",
    "CjQgMCBvYmoKPDwKICAvVHlwZSAvRm9udAogIC9TdWJ0eXBlIC9UeXBlMQogIC9CYXNlRm9udCAvSGVsdmV0aWNhLUJvbGQK",
    "Pj4KZW5kb2JqCgo1IDAgb2JqCjw8CiAgL1R5cGUgL0ZvbnQKICAvU3VidHlwZSAvVHlwZTEKICAvQmFzZUZvbnQgL0NvdXJp",
    "ZXIKPj4KZW5kb2JqCgo2IDAgb2JqCjw8CiAgL1R5cGUgL1BhZ2UKICAvTWVkaWFCb3ggWzAgMCA1OTUgODQyXQogIC9QYXJl",
    "bnQgMiAwIFIKICAvQ29udGVudHMgNyAwIFIKICAvUmVzb3VyY2VzIDw8CiAgICAvRm9udCA8PAogICAgICAvRjEgMyAwIFIK",
    "ICAgICAgL0YyIDQgMCBSCiAgICAgIC9GMyA1IDAgUgogICAgPj4KICA+Pgo+PgplbmRvYmoKCjcgMCBvYmoKPDwKICAvTGVu",
    "Z3RoIDc0NzQKPj4Kc3RyZWFtCnEKMC4xIDAuMjIgMC4zOCByZwo0NiA3NTYgNTAzIDUyIHJlCmYKUQpxCjEgMSAxIHJnCkJU",
    "Ci9GMiAxNiBUZgo2MCA3ODYgVGQKKFplY0F1ZGl0IC0gVmVyaWZpYWJsZSBaY2FzaCBEb25hdGlvbiBBdWRpdCBSZXBvcnQp",
    "IFRqCkVUClEKcQowLjg0IDAuOSAwLjk2IHJnCkJUCi9GMSA5LjUgVGYKNjAgNzY4IFRkCihMb2NhbC1GaXJzdCBTZWxlY3Rp",
    "dmUgRGlzY2xvc3VyZSBSZXBvcnQgIHwgIE5ldHdvcms6IFJFR1RFU1QgIHwgIFRvb2wgdjAuMy4wKSBUagpFVApRCnEKMC4x",
    "IDAuMjIgMC4zOCByZwpCVAovRjIgMTIgVGYKNDYgNzMwIFRkCigxLiBBdWRpdCBNZXRhZGF0YSkgVGoKRVQKUQpxCjAuNzUg",
    "MC44IDAuODggUkcKMC44IHcKNDYgNzI1IG0KNTQ5IDcyNSBsClMKUQpxCjAuMiAwLjIgMC4yIHJnCkJUCi9GMiA5LjUgVGYK",
    "NDYgNzExIFRkCihSZXBvcnQgSUQ6KSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YzIDkgVGYKMTkxIDcxMSBU",
    "ZAooemVjYXVkaXQtODlhZWZiMTktNDE3NC00OTdlLTkwYjQtYTQyYzJmMGY1NTJkKSBUagpFVApRCnEKMC4yIDAuMiAwLjIg",
    "cmcKQlQKL0YyIDkuNSBUZgo0NiA2OTcgVGQKKFNpZ25pbmcgS2V5IEZpbmdlcnByaW50OikgVGoKRVQKUQpxCjAuMTIgMC4x",
    "MiAwLjEyIHJnCkJUCi9GMyA5IFRmCjE5MSA2OTcgVGQKKDU2NzkwYzU0YmZlM2M3NGIpIFRqCkVUClEKcQowLjIgMC4yIDAu",
    "MiByZwpCVAovRjIgOS41IFRmCjQ2IDY4MyBUZAooVG9vbCAmIFNjaGVtYTopIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiBy",
    "ZwpCVAovRjEgOSBUZgoxOTEgNjgzIFRkCih6ZWNhdWRpdCB2MC4zLjAgKHNjaGVtYSAxLjIuMCkpIFRqCkVUClEKcQowLjIg",
    "MC4yIDAuMiByZwpCVAovRjIgOS41IFRmCjQ2IDY2OSBUZAooTmV0d29yazopIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiBy",
    "ZwpCVAovRjEgOSBUZgoxOTEgNjY5IFRkCihyZWd0ZXN0KSBUagpFVApRCnEKMC4yIDAuMiAwLjIgcmcKQlQKL0YyIDkuNSBU",
    "Zgo0NiA2NTUgVGQKKFNjYW5uZWQgSGVpZ2h0IFJhbmdlOikgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMSA5",
    "IFRmCjE5MSA2NTUgVGQKKDEuLj0xMDAgKGluY2x1c2l2ZSkpIFRqCkVUClEKcQowLjIgMC4yIDAuMiByZwpCVAovRjIgOS41",
    "IFRmCjQ2IDY0MSBUZAooQ292ZXJhZ2UgU3RhdHVzOikgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMSA5IFRm",
    "CjE5MSA2NDEgVGQKKENvbXBsZXRlIChjb250aWd1b3VzIHNjYW5uZWQgcmFuZ2UpKSBUagpFVApRCnEKMC4yIDAuMiAwLjIg",
    "cmcKQlQKL0YyIDkuNSBUZgo0NiA2MjcgVGQKKENoYWluIENvbnRpbnVpdHk6KSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIg",
    "cmcKQlQKL0YxIDkgVGYKMTkxIDYyNyBUZAooU3RyaWN0IHByZXZfaGFzaCBjb250aW51aXR5IGVuZm9yY2VkIGFjcm9zcyBh",
    "bGwgcmVjb3JkZWQgcnVucykgVGoKRVQKUQpxCjAuMiAwLjIgMC4yIHJnCkJUCi9GMiA5LjUgVGYKNDYgNjEzIFRkCihTY2Fu",
    "IEludGVncml0eTopIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjEgOSBUZgoxOTEgNjEzIFRkCihObyBxdWFy",
    "YW50aW5lZCB0cmFuc3BhcmVudCB0eHMgb3IgU2FwbGluZyBhY3RpdmF0aW9uIG92ZXJyaWRlcyByZWNvcmRlZCkgVGoKRVQK",
    "UQpxCjAuMiAwLjIgMC4yIHJnCkJUCi9GMiA5LjUgVGYKNDYgNTk5IFRkCihQb29sIENvdmVyYWdlOikgVGoKRVQKUQpxCjAu",
    "MTIgMC4xMiAwLjEyIHJnCkJUCi9GMSA5IFRmCjE5MSA1OTkgVGQKKFQ6c2Nhbm5lZCBTOnNjYW5uZWQgTzpzY2FubmVkIEk6",
    "c2Nhbm5lZCkgVGoKRVQKUQpxCjAuMiAwLjIgMC4yIHJnCkJUCi9GMiA5LjUgVGYKNDYgNTg1IFRkCihFbmQgQmxvY2sgSGFz",
    "aDopIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjMgOSBUZgoxOTEgNTg1IFRkCihjY2NjY2NjY2NjY2NjY2Nj",
    "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjKSBUagpFVApRCnEKMC4yIDAuMiAwLjIg",
    "cmcKQlQKL0YyIDkuNSBUZgo0NiA1NzEgVGQKKFRyYW5zcGFyZW50IEdhcCBMaW1pdDopIFRqCkVUClEKcQowLjEyIDAuMTIg",
    "MC4xMiByZwpCVAovRjEgOSBUZgoxOTEgNTcxIFRkCigyMCBwMnBraCBpbmRpY2VzIChtaW4gZWZmZWN0aXZlIGFjcm9zcyBj",
    "b3ZlcmVkIGhlaWdodHMpKSBUagpFVApRCnEKMC4yIDAuMiAwLjIgcmcKQlQKL0YyIDkuNSBUZgo0NiA1NTcgVGQKKFRpcCBT",
    "Y2FuIFJ1bjopIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjEgOSBUZgoxOTEgNTU3IFRkCihSdW4gIzEgYXQg",
    "MjAyMy0xMS0xNFQyMjoxMzoyMFogKDEgdG90YWwgcnVucykpIFRqCkVUClEKcQowLjIgMC4yIDAuMiByZwpCVAovRjIgOS41",
    "IFRmCjQ2IDU0MyBUZAooTWluIENvbmZpcm1hdGlvbnM6KSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YxIDkg",
    "VGYKMTkxIDU0MyBUZAooMSBibG9jayhzKSAoMCBleGNsdWRlZCkpIFRqCkVUClEKcQowLjIgMC4yIDAuMiByZwpCVAovRjIg",
    "OS41IFRmCjQ2IDUyOSBUZAooTWVtbyBEaXNjbG9zdXJlOikgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMSA5",
    "IFRmCjE5MSA1MjkgVGQKKFJlZGFjdGVkIGJ5IGRlZmF1bHQgKHBhc3MgLS1pbmNsdWRlLW1lbW9zIHRvIGRpc2Nsb3NlKSkg",
    "VGoKRVQKUQpxCjAuMiAwLjIgMC4yIHJnCkJUCi9GMiA5LjUgVGYKNDYgNTE1IFRkCihSZXBvcnQgR2VuZXJhdGVkIChVVEMp",
    "OikgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMSA5IFRmCjE5MSA1MTUgVGQKKDIwMjYtMTItMjJUMjE6Mjg6",
    "NTRaKSBUagpFVApRCnEKMC4yIDAuMiAwLjIgcmcKQlQKL0YyIDkuNSBUZgo0NiA1MDEgVGQKKENvbmZpcm1hdGlvbiBTbmFw",
    "c2hvdDopIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjEgOSBUZgoxOTEgNTAxIFRkCihNZWFzdXJlZCBhdCBl",
    "bmRfaGVpZ2h0IDEwMCAobm90IGxpdmUgY2hhaW4gdGlwKSkgVGoKRVQKUQpxCjAuMSAwLjIyIDAuMzggcmcKQlQKL0YyIDEy",
    "IFRmCjQ2IDQ3OSBUZAooMi4gRG9uYXRpb24gU3VtbWFyeSBieSBQb29sKSBUagpFVApRCnEKMC43NSAwLjggMC44OCBSRwow",
    "Ljggdwo0NiA0NzQgbQo1NDkgNDc0IGwKUwpRCnEKMC45MiAwLjk0IDAuOTcgcmcKNDYgNDU2IDUwMyAxOCByZQpmClEKcQow",
    "LjEgMC4yMiAwLjM4IHJnCkJUCi9GMiA5LjUgVGYKNTQgNDYxIFRkCihWYWx1ZSBQb29sKSBUagpFVApRCnEKMC4xIDAuMjIg",
    "MC4zOCByZwpCVAovRjIgOS41IFRmCjIyMSA0NjEgVGQKKFBheW1lbnRzKSBUagpFVApRCnEKMC4xIDAuMjIgMC4zOCByZwpC",
    "VAovRjIgOS41IFRmCjMwMSA0NjEgVGQKKFRvdGFsIChaRUMpKSBUagpFVApRCnEKMC4xIDAuMjIgMC4zOCByZwpCVAovRjIg",
    "OS41IFRmCjQyMSA0NjEgVGQKKFRvdGFsICh6YXRvc2hpKSkgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMSA5",
    "LjUgVGYKNTQgNDQzIFRkCihUcmFuc3BhcmVudCAocDJwa2gpKSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0Yz",
    "IDkgVGYKMjIxIDQ0MyBUZAooMCkgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMyA5IFRmCjMwMSA0NDMgVGQK",
    "KDAuMDAwMDAwMDApIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjMgOSBUZgo0MjEgNDQzIFRkCigwKSBUagpF",
    "VApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YxIDkuNSBUZgo1NCA0MjUgVGQKKFNhcGxpbmcpIFRqCkVUClEKcQowLjEy",
    "IDAuMTIgMC4xMiByZwpCVAovRjMgOSBUZgoyMjEgNDI1IFRkCigxKSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQK",
    "L0YzIDkgVGYKMzAxIDQyNSBUZAooMC41MDAwMDAwMCkgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMyA5IFRm",
    "CjQyMSA0MjUgVGQKKDUwMDAwMDAwKSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YxIDkuNSBUZgo1NCA0MDcg",
    "VGQKKE9yY2hhcmQpIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjMgOSBUZgoyMjEgNDA3IFRkCigwKSBUagpF",
    "VApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YzIDkgVGYKMzAxIDQwNyBUZAooMC4wMDAwMDAwMCkgVGoKRVQKUQpxCjAu",
    "MTIgMC4xMiAwLjEyIHJnCkJUCi9GMyA5IFRmCjQyMSA0MDcgVGQKKDApIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpC",
    "VAovRjEgOS41IFRmCjU0IDM4OSBUZAooSXJvbndvb2QgKE5VNi4zKSkgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJU",
    "Ci9GMyA5IFRmCjIyMSAzODkgVGQKKDApIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjMgOSBUZgozMDEgMzg5",
    "IFRkCigwLjAwMDAwMDAwKSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YzIDkgVGYKNDIxIDM4OSBUZAooMCkg",
    "VGoKRVQKUQpxCjAuNDUgMC41IDAuNTggUkcKMC44IHcKNDYgMzgyIG0KNTQ5IDM4MiBsClMKUQpxCjAuOTUgMC45NiAwLjk4",
    "IHJnCjQ2IDM2NiA1MDMgMTggcmUKZgpRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YyIDkuNSBUZgo1NCAzNzEgVGQKKFRP",
    "VEFMKSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YzIDkgVGYKMjIxIDM3MSBUZAooMSkgVGoKRVQKUQpxCjAu",
    "MTIgMC4xMiAwLjEyIHJnCkJUCi9GMyA5IFRmCjMwMSAzNzEgVGQKKDAuNTAwMDAwMDApIFRqCkVUClEKcQowLjEyIDAuMTIg",
    "MC4xMiByZwpCVAovRjMgOSBUZgo0MjEgMzcxIFRkCig1MDAwMDAwMCkgVGoKRVQKUQpxCjAuMSAwLjIyIDAuMzggcmcKQlQK",
    "L0YyIDEyIFRmCjQ2IDMzOCBUZAooMy4gQ29uZmlybWVkIERvbmF0aW9ucykgVGoKRVQKUQpxCjAuNzUgMC44IDAuODggUkcK",
    "MC44IHcKNDYgMzMzIG0KNTQ5IDMzMyBsClMKUQpxCjAuMzIgMC4zNiAwLjQyIHJnCkJUCi9GMSA4LjUgVGYKNDYgMzE5IFRk",
    "CihOb3RlOiBDb25maXJtYXRpb24gY291bnRzIChDb25mKSByZWZsZWN0IGEgc25hcHNob3QgbWVhc3VyZWQgYXQgZW5kX2hl",
    "aWdodCAxMDAgYW5kIGRvIG5vdCB1cGRhdGUpIFRqCkVUClEKcQowLjMyIDAuMzYgMC40MiByZwpCVAovRjEgOC41IFRmCjQ2",
    "IDMwNy41IFRkCihhdXRvbWF0aWNhbGx5IGFzIGxhdGVyIGJsb2NrcyBhcmUgbWluZWQuKSBUagpFVApRCnEKMC45NSAwLjk2",
    "IDAuOTggcmcKNDYgMjg5IDUwMyAxNiByZQpmClEKcQowLjEgMC4yMiAwLjM4IHJnCkJUCi9GMiA4LjUgVGYKNTIgMjkzIFRk",
    "CigjMSB8IEhlaWdodCA1MCB8IENvbmY6IDUxIHwgUG9vbDogU2FwbGluZyB8IE91dCAjMCB8IDAuNTAwMDAwMDAgWkVDICg1",
    "MDAwMDAwMCB6YXQpKSBUagpFVApRCnEKMC4yNSAwLjI1IDAuMjUgcmcKQlQKL0YyIDguNSBUZgo1MiAyNzUgVGQKKFRYSUQ6",
    "KSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YzIDguMiBUZgo4OCAyNzUgVGQKKDIyMjIyMjIyMjIyMjIyMjIy",
    "MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIpIFRqCkVUClEKcQowLjE1IDAuMTUgMC4x",
    "NSByZwpCVAovRjEgOC40IFRmCjUyIDI2Mi41IFRkCihEZXRlY3RlZDogdHJ1ZSB8IFNlbmRlciBJZGVudGlmaWVkOiBmYWxz",
    "ZSB8IENsYXNzaWZpY2F0aW9uOiBJbnN1ZmZpY2llbnQgaW5mb3JtYXRpb24gLykgVGoKRVQKUQpxCjAuMTUgMC4xNSAwLjE1",
    "IHJnCkJUCi9GMSA4LjQgVGYKNTIgMjUxIFRkCihVbnZlcmlmaWFibGUpIFRqCkVUClEKcQowLjE4IDAuMjQgMC4zMiByZwpC",
    "VAovRjEgOC4yIFRmCjUyIDIzOS41IFRkCihWZXJpZmljYXRpb246IENyeXB0b2dyYXBoaWNhbGx5IFZlcmlmaWVkIFJlY2Vp",
    "cHQgKFNoaWVsZGVkIFVudmVyaWZpYWJsZSBPcmlnaW4pIHwgUmlzazopIFRqCkVUClEKcQowLjE4IDAuMjQgMC4zMiByZwpC",
    "VAovRjEgOC4yIFRmCjUyIDIyOCBUZAooSW5zdWZmaWNpZW50IG9uLWNoYWluIHZpc2liaWxpdHkgZm9yIGF1dG9tYXRlZCBy",
    "aXNrIHNjcmVlbmluZykgVGoKRVQKUQpxCjAuMzIgMC4zNCAwLjM4IHJnCkJUCi9GMSA4LjIgVGYKNTIgMjE2LjUgVGQKKExp",
    "bWl0YXRpb25zOiBTYXBsaW5nIHNoaWVsZGVkIHRyYW5zYWN0aW9uOiBzZW5kZXIgYWRkcmVzcyBhbmQgZnVuZGluZyBvcmln",
    "aW4gYXJlKSBUagpFVApRCnEKMC4zMiAwLjM0IDAuMzggcmcKQlQKL0YxIDguMiBUZgo1MiAyMDUgVGQKKGNyeXB0b2dyYXBo",
    "aWNhbGx5IGhpZGRlbiBvbi1jaGFpbiBhbmQgY2Fubm90IGJlIHZlcmlmaWVkIGZyb20gYSB2aWV3aW5nIGtleS4pIFRqCkVU",
    "ClEKcQowLjIyIDAuMjUgMC4zIHJnCkJUCi9GMSA4LjIgVGYKNTIgMTkzLjUgVGQKKE1lbW8gU3RhdHVzOiBlbXB0eSkgVGoK",
    "RVQKUQpxCjAuMSAwLjIyIDAuMzggcmcKQlQKL0YyIDEyIFRmCjQ2IDE2OCBUZAooNC4gTWV0aG9kb2xvZ3kgJiBDcnlwdG9n",
    "cmFwaGljIExpbWl0YXRpb25zKSBUagpFVApRCnEKMC43NSAwLjggMC44OCBSRwowLjggdwo0NiAxNjMgbQo1NDkgMTYzIGwK",
    "UwpRCnEKMC4xNSAwLjE1IDAuMTUgcmcKQlQKL0YyIDkuNSBUZgo0NiAxNDkgVGQKKFZlcmlmaWNhdGlvbiBTY29wZSkgVGoK",
    "RVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9GMSA5IFRmCjQ2IDEzNiBUZAooQWxsIHNoaWVsZGVkIG5vdGVzIGFjcm9z",
    "cyBTYXBsaW5nLCBPcmNoYXJkLCBhbmQgSXJvbndvb2QgKE5VNi4zKSB3ZXJlIGRldGVjdGVkIGxvY2FsbHkgdmlhKSBUagpF",
    "VApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQKL0YxIDkgVGYKNDYgMTIzLjUgVGQKKHRyaWFsIGRlY3J5cHRpb24gdXNpbmcg",
    "YSByZWFkLW9ubHkgVW5pZmllZCBJbmNvbWluZyBWaWV3aW5nIEtleSAoVUlWSykuIFRyYW5zcGFyZW50IGV4dGVybmFsKSBU",
    "agpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQKL0YxIDkgVGYKNDYgMTExIFRkCihwMnBraCByZWNlaXZpbmcgYWRkcmVz",
    "c2VzIChtLzQ0Jy8xMzMnL2FjY291bnQnLzAvaSkgd2VyZSBkZXJpdmVkIGxvY2FsbHkgaW4gY29uc2VjdXRpdmUpIFRqCkVU",
    "ClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBUZgo0NiA5OC41IFRkCihkeW5hbWljIGdhcC1saW1pdCBiYXRjaGVz",
    "IGFuZCBxdWVyaWVkIGFnYWluc3QgdGhlIGxvY2FsIFphaW5vIGdSUEMgaW5kZXhlciB1bnRpbCBhIGZ1bGwgZW1wdHkpIFRq",
    "CkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBUZgo0NiA4NiBUZAooYmF0Y2ggd2FzIG9ic2VydmVkLiBObyBz",
    "ZWVkIHBocmFzZSBvciBzcGVuZGluZyBrZXkgd2FzIGV2ZXIgcmVxdWVzdGVkLCBhbmQgbm8gdmlld2luZyBrZXkpIFRqCkVU",
    "ClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBUZgo0NiA3My41IFRkCihtYXRlcmlhbCB3YXMgbG9nZ2VkLCBwZXJz",
    "aXN0ZWQgaW4gU1FMaXRlLCBvciB0cmFuc21pdHRlZCBvdmVyIGFueSBuZXR3b3JrLikgVGoKRVQKUQpxCjAuODIgMC44NCAw",
    "Ljg4IFJHCjAuNSB3CjQ2IDQwIG0KNTQ5IDQwIGwKUwowLjQyIDAuNDUgMC41IHJnCkJUCi9GMSA4IFRmCjQ2IDI4IFRkCiha",
    "ZWNBdWRpdCBMb2NhbC1GaXJzdCBWZXJpZmlhYmxlIERvbmF0aW9uIEF1ZGl0IFJlcG9ydCAgfCAgUGFnZSAxIG9mIDIpIFRq",
    "CkVUClEKZW5kc3RyZWFtCmVuZG9iagoKOCAwIG9iago8PAogIC9UeXBlIC9QYWdlCiAgL01lZGlhQm94IFswIDAgNTk1IDg0",
    "Ml0KICAvUGFyZW50IDIgMCBSCiAgL0NvbnRlbnRzIDkgMCBSCiAgL1Jlc291cmNlcyA8PAogICAgL0ZvbnQgPDwKICAgICAg",
    "L0YxIDMgMCBSCiAgICAgIC9GMiA0IDAgUgogICAgICAvRjMgNSAwIFIKICAgID4+CiAgPj4KPj4KZW5kb2JqCgo5IDAgb2Jq",
    "Cjw8CiAgL0xlbmd0aCA3Mjg5Cj4+CnN0cmVhbQpxCjAuMTUgMC4xNSAwLjE1IHJnCkJUCi9GMiA5LjUgVGYKNDYgNzk0IFRk",
    "CihDcnlwdG9ncmFwaGljIEludGVncml0eSB2cy4gRGF0YSBDb21wbGV0ZW5lc3MpIFRqCkVUClEKcQowLjE4IDAuMTggMC4x",
    "OCByZwpCVAovRjEgOSBUZgo0NiA3ODEgVGQKKENyeXB0b2dyYXBoaWMgSW50ZWdyaXR5OiBUaGUgRWQyNTUxOSBzaWduYXR1",
    "cmVzIGFuZCBTSEEtMjU2IGRpZ2VzdHMgXChwYXlsb2FkX3NoYTI1NiwpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpC",
    "VAovRjEgOSBUZgo0NiA3NjguNSBUZAooY3N2X3NoYTI1NiwgYW5kIGJ1bmRsZV9tYW5pZmVzdC5wYXlsb2FkLnBkZl9zaGEy",
    "NTZcKSBwcm92ZSBvbmx5IHRoYXQgYXVkaXRfcmVwb3J0Lmpzb24sKSBUagpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQK",
    "L0YxIDkgVGYKNDYgNzU2IFRkCihhdWRpdF9yZXBvcnQuY3N2LCBhbmQgYXVkaXRfcmVwb3J0LnBkZiBoYXZlIG5vdCBiZWVu",
    "IGFsdGVyZWQgc2luY2UgdGhleSB3ZXJlIHNpZ25lZCBieSB0aGUpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAov",
    "RjEgOSBUZgo0NiA3NDMuNSBUZAooaG9sZGVyIG9mIHRoZSBFZDI1NTE5IHNpZ25pbmcga2V5LiBBIFZBTElEIHZlcmlmaWNh",
    "dGlvbiByZXN1bHQgY29uZmlybXMgdGFtcGVyLWV2aWRlbmNlIG9mIHRoZSkgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJn",
    "CkJUCi9GMSA5IFRmCjQ2IDczMSBUZAooZXhwb3J0ZWQgYXJ0aWZhY3RzLCBub3QgaW5kZXBlbmRlbnQgYmxvY2tjaGFpbiBh",
    "dHRlc3RhdGlvbi4pIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBUZgo0NiA3MTQuNSBUZAooRGF0YSBD",
    "b21wbGV0ZW5lc3M6IFRoZSBzaWduYXR1cmUgZG9lcyBub3QgYnkgaXRzZWxmIHByb3ZlIHRoYXQgYWxsIGhpc3RvcmljYWwg",
    "ZG9uYXRpb25zIHRvIHRoZSkgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9GMSA5IFRmCjQ2IDcwMiBUZAood2Fs",
    "bGV0IGFyZSBpbmNsdWRlZC4gQ29tcGxldGVuZXNzIGRlcGVuZHMgb24gc2Nhbm5pbmcgZnJvbSB0aGUgdHJ1ZSB3YWxsZXQg",
    "Y3JlYXRpb24gKGJpcnRoZGF5KSkgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9GMSA5IFRmCjQ2IDY4OS41IFRk",
    "CihoZWlnaHQgdGhyb3VnaCB0aGUgdGFyZ2V0IGVuZCBoZWlnaHQgKHNlZSBtZXRhZGF0YS5zY2FubmVkX2hlaWdodF9yYW5n",
    "ZSkgdXNpbmcgYSB0cnVzdHdvcnRoeSwpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBUZgo0NiA2Nzcg",
    "VGQKKGZ1bGx5IHN5bmNlZCBaYWlubyBpbmRleGVyLCBhbmQgb24gYWxsIHRyYW5zcGFyZW50IHJlY2VpcHRzIG9jY3Vycmlu",
    "ZyB3aXRoaW4gY29uc2VjdXRpdmUpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBUZgo0NiA2NjQuNSBU",
    "ZAooZHluYW1pYyBnYXAtbGltaXQgYmF0Y2hlcyBcKG1ldGFkYXRhLnRyYW5zcGFyZW50X2dhcF9saW1pdCByZWZsZWN0cyB0",
    "aGUgbWluaW11bSBlZmZlY3RpdmUgZ2FwKSBUagpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQKL0YxIDkgVGYKNDYgNjUy",
    "IFRkCihsaW1pdCBhY3Jvc3MgYWxsIGNvdmVyZWQgaGVpZ2h0cywgd2hpbGUgbGF0ZXN0X3NjYW5fcnVuX2lkIGFuZCBsYXRl",
    "c3Rfc2Nhbl9hdF91dGMgcmVmZXIgdG8gdGhlKSBUagpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQKL0YxIDkgVGYKNDYg",
    "NjM5LjUgVGQKKGxhdGVzdCBzY2FuIHJ1biBjb3ZlcmluZyBlbmRfaGVpZ2h0XCkuIEV4cG9ydCBmYWlscyBjbG9zZWQgaWYg",
    "YW55IHN0b3JlZCBkb25hdGlvbiBmYWxscyBvdXRzaWRlKSBUagpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQKL0YxIDkg",
    "VGYKNDYgNjI3IFRkCihtZXRhZGF0YS5zY2FubmVkX3Jhbmdlcy4gV2hlbiBwcmVzZW50LCBtZXRhZGF0YS5taXNzaW5nX3By",
    "ZXZfaGFzaF9vdmVycmlkZSByZXBvcnRzIHRvdGFscykgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9GMSA5IFRm",
    "CjQ2IDYxNC41IFRkCihhY3Jvc3MgcmVjb3JkZWQgc3Vydml2aW5nIHNjYW4gcnVucyBjb250cmlidXRpbmcgdG8gY292ZXJl",
    "ZCBoZWlnaHQgaW50ZXJ2YWxzIFwoY291bnRzIG1heSBzdGlsbCkgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9G",
    "MSA5IFRmCjQ2IDYwMiBUZAoocmVmbGVjdCBvdmVybGFwcGluZyByZXNjYW5zXCksIHdoaWxlIHVucmVjb3JkZWRfc2Nhbl9y",
    "dW5zIGRpc2Nsb3NlcyBjb250cmlidXRpbmcgcnVucyBsYWNraW5nKSBUagpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQK",
    "L0YxIDkgVGYKNDYgNTg5LjUgVGQKKHJlY29yZGVkIG92ZXJyaWRlIG1ldGFkYXRhIFwob21pdHRpbmcgbWlzc2luZ19wcmV2",
    "X2hhc2hfb3ZlcnJpZGUgbWVhbnMgbm8gY29udHJpYnV0aW5nIHJ1bikgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJU",
    "Ci9GMSA5IFRmCjQ2IDU3NyBUZAoocmVjb3JkZWQgb3ZlcnJpZGUgbWV0YWRhdGEsIG5ldmVyIHRoYXQgdGhlIG92ZXJyaWRl",
    "IHdhcyB1bnVzZWRcKS4gV2hlbiBwcmVzZW50LCkgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9GMSA5IFRmCjQ2",
    "IDU2NC41IFRkCihtZXRhZGF0YS5zY2FuX2ludGVncml0eSBhZ2dyZWdhdGVzIHRyYW5zcGFyZW50IHF1YXJhbnRpbmUgY291",
    "bnRzL3JhbmdlcyBhbmQgU2FwbGluZyBhY3RpdmF0aW9uKSBUagpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQKL0YxIDkg",
    "VGYKNDYgNTUyIFRkCihvdmVycmlkZSBwcm92ZW5hbmNlIGFjcm9zcyByZWNvcmRlZCBzdXJ2aXZpbmcgc2NhbiBydW5zIGNv",
    "bnRyaWJ1dGluZyB0byBjb3ZlcmVkIGhlaWdodCkgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9GMSA5IFRmCjQ2",
    "IDUzOS41IFRkCihpbnRlcnZhbHMgXChvbWl0dGluZyBtZXRhZGF0YS5zY2FuX2ludGVncml0eSBvciByZXBvcnRpbmcgdW5y",
    "ZWNvcmRlZF9zY2FuX3J1bnMgPiAwIG1lYW5zIHNjYW4pIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBU",
    "Zgo0NiA1MjcgVGQKKGludGVncml0eSB3YXMgbm90IGZ1bGx5IHJlY29yZGVkLCBuZXZlciB0aGF0IG5vIHF1YXJhbnRpbmUg",
    "b3Igb3ZlcnJpZGUgb2NjdXJyZWRcKS4pIFRqCkVUClEKcQowLjE1IDAuMTUgMC4xNSByZwpCVAovRjIgOS41IFRmCjQ2IDUx",
    "MC41IFRkCihTaGllbGRlZCBQb29sIFByaXZhY3kgTGltaXRhdGlvbnMpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpC",
    "VAovRjEgOSBUZgo0NiA0OTcuNSBUZAooWmNhc2ggc2hpZWxkZWQgcG9vbHMgKFNhcGxpbmcsIE9yY2hhcmQsIGFuZCBJcm9u",
    "d29vZCkgY3J5cHRvZ3JhcGhpY2FsbHkgY29uY2VhbCBzZW5kZXIpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAov",
    "RjEgOSBUZgo0NiA0ODUgVGQKKGFkZHJlc3NlcyBhbmQgZnVuZGluZyBwcm92ZW5hbmNlIG9uLWNoYWluLiBBbiBJbmNvbWlu",
    "ZyBWaWV3aW5nIEtleSBwcm92ZXMgcmVjZWlwdCBvZiBjb25maXJtZWQpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpC",
    "VAovRjEgOSBUZgo0NiA0NzIuNSBUZAooZnVuZHMgYW5kIGV4YWN0IGFtb3VudHMsIGJ1dCBjYW5ub3QgY3J5cHRvZ3JhcGhp",
    "Y2FsbHkgaWRlbnRpZnkgdGhlIHNlbmRlciBvciBzb3VyY2UgcG9vbCBmb3IpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCBy",
    "ZwpCVAovRjEgOSBUZgo0NiA0NjAgVGQKKHNoaWVsZGVkIHRyYW5zYWN0aW9ucyBvciBzaGllbGRlZC10by10cmFuc3BhcmVu",
    "dCBkZXNoaWVsZGluZyBvdXRwdXRzLiBTdWNoIHRyYW5zYWN0aW9ucyBhcmUpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCBy",
    "ZwpCVAovRjEgOSBUZgo0NiA0NDcuNSBUZAooZXhwbGljaXRseSBsYWJlbGVkIGFzICdJbnN1ZmZpY2llbnQgaW5mb3JtYXRp",
    "b24gLyBVbnZlcmlmaWFibGUnIHdpdGggc2VuZGVyX2lkZW50aWZpZWQgc2V0IHRvKSBUagpFVApRCnEKMC4xOCAwLjE4IDAu",
    "MTggcmcKQlQKL0YxIDkgVGYKNDYgNDM1IFRkCihmYWxzZS4gQW55IGRlY3J5cHRlZCBtZW1vIHRleHQgaXMgc2VsZi1kZWNs",
    "YXJlZCBmcmVlIHRleHQgZnJvbSB0aGUgc2VuZGVyIFwobm90IGNyeXB0b2dyYXBoaWMpIFRqCkVUClEKcQowLjE4IDAuMTgg",
    "MC4xOCByZwpCVAovRjEgOSBUZgo0NiA0MjIuNSBUZAoocHJvb2Ygb2YgaWRlbnRpdHlcKSBhbmQgaXMgcmVkYWN0ZWQgYnkg",
    "ZGVmYXVsdCB1bmxlc3MgLS1pbmNsdWRlLW1lbW9zIGlzIGV4cGxpY2l0bHkgZW5hYmxlZC4pIFRqCkVUClEKcQowLjE1IDAu",
    "MTUgMC4xNSByZwpCVAovRjIgOS41IFRmCjQ2IDQwNiBUZAooQ2xhc3NpZmljYXRpb24gRGVmaW5pdGlvbnMpIFRqCkVUClEK",
    "cQowLjIyIDAuMjIgMC4yMiByZwpCVAovRjEgOC41IFRmCjQ2IDM5MyBUZAooLSBObyBhdXRvbWF0ZWQgcmlzayBmbGFncyB0",
    "cmlnZ2VyZWQgKG5vdCBhbiBBTUwvY29tcGxpYW5jZSBjbGVhcmFuY2UpOiBPYnNlcnZhYmxlIHRyYW5zcGFyZW50KSBUagpF",
    "VApRCnEKMC4yMiAwLjIyIDAuMjIgcmcKQlQKL0YxIDguNSBUZgo0NiAzODEuNSBUZAooaW5wdXRzIG9yIGNvaW5iYXNlIG9y",
    "aWdpbnMgd2VyZSBpbnNwZWN0ZWQgd2l0aCBubyBhdXRvbWF0ZWQgcmlzayBmbGFncyB0cmlnZ2VyZWQgaW4gbG9jYWwpIFRq",
    "CkVUClEKcQowLjIyIDAuMjIgMC4yMiByZwpCVAovRjEgOC41IFRmCjQ2IDM3MCBUZAoodmVyaWZpY2F0aW9uIHNjb3BlLiBU",
    "aGlzIGlzIE5PVCBhbiBBTUwsIEtZQywgb3IgbGVnYWwgY29tcGxpYW5jZSBjbGVhcmFuY2UsIGFuZCByZWFsLXdvcmxkKSBU",
    "agpFVApRCnEKMC4yMiAwLjIyIDAuMjIgcmcKQlQKL0YxIDguNSBUZgo0NiAzNTguNSBUZAooaWRlbnRpdHkgY2Fubm90IGJl",
    "IGVzdGFibGlzaGVkIGZyb20gY2hhaW4gZGF0YSBhbG9uZS4pIFRqCkVUClEKcQowLjIyIDAuMjIgMC4yMiByZwpCVAovRjEg",
    "OC41IFRmCjQ2IDM0MyBUZAooLSBQb3RlbnRpYWwgcmlzayBpbmRpY2F0b3JzIGRldGVjdGVkOiBPYnNlcnZhYmxlIG9uLWNo",
    "YWluIGRhdGEgdHJpZ2dlcmVkIGEgbG9jYWxseSBjb25maWd1cmVkKSBUagpFVApRCnEKMC4yMiAwLjIyIDAuMjIgcmcKQlQK",
    "L0YxIDguNSBUZgo0NiAzMzEuNSBUZAoocmV2aWV3IGluZGljYXRvciByZXF1aXJpbmcgbWFudWFsIGNvbXBsaWFuY2UgZm9s",
    "bG93LXVwLikgVGoKRVQKUQpxCjAuMjIgMC4yMiAwLjIyIHJnCkJUCi9GMSA4LjUgVGYKNDYgMzE2IFRkCigtIEhpZ2gtcmlz",
    "ayBhc3NvY2lhdGlvbiBkZXRlY3RlZDogT2JzZXJ2YWJsZSB0cmFuc3BhcmVudCBpbnB1dCBkYXRhIG1hdGNoZWQgYSB2ZXJp",
    "ZmllZCBoaWdoLXJpc2spIFRqCkVUClEKcQowLjIyIDAuMjIgMC4yMiByZwpCVAovRjEgOC41IFRmCjQ2IDMwNC41IFRkCihp",
    "bmRpY2F0b3IgdW5kZXIgbG9jYWwgc2NyZWVuaW5nIHJ1bGVzLikgVGoKRVQKUQpxCjAuMjIgMC4yMiAwLjIyIHJnCkJUCi9G",
    "MSA4LjUgVGYKNDYgMjg5IFRkCigtIEluc3VmZmljaWVudCBpbmZvcm1hdGlvbiAvIFVudmVyaWZpYWJsZTogU2VuZGVyIGFk",
    "ZHJlc3Mgb3IgZnVuZGluZyBwcm92ZW5hbmNlIGlzKSBUagpFVApRCnEKMC4yMiAwLjIyIDAuMjIgcmcKQlQKL0YxIDguNSBU",
    "Zgo0NiAyNzcuNSBUZAooY3J5cHRvZ3JhcGhpY2FsbHkgaGlkZGVuIFwoZS5nLiwgU2FwbGluZywgT3JjaGFyZCwgSXJvbndv",
    "b2QsIG9yIHNoaWVsZGVkLWZ1bmRlZCB0cmFuc3BhcmVudCkgVGoKRVQKUQpxCjAuMjIgMC4yMiAwLjIyIHJnCkJUCi9GMSA4",
    "LjUgVGYKNDYgMjY2IFRkCihvdXRwdXRcKSBhbmQgY2Fubm90IGJlIHZlcmlmaWVkIGZyb20gdmlld2luZyBrZXlzIGFsb25l",
    "LikgVGoKRVQKUQpxCjAuMSAwLjIyIDAuMzggcmcKQlQKL0YyIDEyIFRmCjQ2IDI0Mi41IFRkCig1LiBDcnlwdG9ncmFwaGlj",
    "IEludGVncml0eSAmIEVkMjU1MTkgU2lnbmF0dXJlKSBUagpFVApRCnEKMC43NSAwLjggMC44OCBSRwowLjggdwo0NiAyMzcu",
    "NSBtCjU0OSAyMzcuNSBsClMKUQpxCjAuMiAwLjIgMC4yIHJnCkJUCi9GMiA5LjUgVGYKNDYgMjIzLjUgVGQKKFNpZ25hdHVy",
    "ZSBBbGdvcml0aG06KSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YxIDkgVGYKMTkxIDIyMy41IFRkCihFZDI1",
    "NTE5KSBUagpFVApRCnEKMC4yIDAuMiAwLjIgcmcKQlQKL0YyIDkuNSBUZgo0NiAyMDkuNSBUZAooUHVibGljIEtleSAoRWQy",
    "NTUxOSk6KSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YzIDkgVGYKMTkxIDIwOS41IFRkCihmOWQxOWY4NzEy",
    "YjU0NDhlYzM1NTVjMTVlM2NkNTQ5YjRiZWZkNWFhZWJkMTY4MDNkMTY3Y2E4NzdmYjhlYjEzKSBUagpFVApRCnEKMC4yIDAu",
    "MiAwLjIgcmcKQlQKL0YyIDkuNSBUZgo0NiAxOTUuNSBUZAooUGF5bG9hZCBTSEEtMjU2OikgVGoKRVQKUQpxCjAuMTIgMC4x",
    "MiAwLjEyIHJnCkJUCi9GMyA5IFRmCjE5MSAxOTUuNSBUZAooMmU1OGMwNzJkMDM2YjdkMmIxMjI4YzUyOTQwNzkwODk2MjNk",
    "YWI3ZWFkYjMyM2IyZWE1NzZmY2E1ZjI4YmYxMykgVGoKRVQKUQpxCjAuMiAwLjIgMC4yIHJnCkJUCi9GMiA5LjUgVGYKNDYg",
    "MTgxLjUgVGQKKENTViBTSEEtMjU2OikgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMyA5IFRmCjE5MSAxODEu",
    "NSBUZAooZTIyYzUxMmRmZGU1NmYzNmU4NjhhOTcwYWM0NDk0ZWMyZWM3ZDhiNDE5ZGYyNTRmZGY2Mjg0MjEyNWZhYjZhZSkg",
    "VGoKRVQKUQpxCjAuMiAwLjIgMC4yIHJnCkJUCi9GMiA5LjUgVGYKNDYgMTY3LjUgVGQKKFNpZ25hdHVyZSAoaGV4KTopIFRq",
    "CkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjMgOC41IFRmCjE5MSAxNjcuNSBUZAooMmExMjYxZTQ4MmI2Yjc3ZTk4",
    "ZWQwYzJkZGUxMmIxYzg3Yzk5NmIxZTA4NTYzYWVkNzFiNzU4NTZiNDI4MTM1YikgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEy",
    "IHJnCkJUCi9GMyA4LjUgVGYKMTkxIDE1NS41IFRkCigxNmEzNGE4M2EzYjM0Zjg3YTk5NDBjYTM1NTU3ZWFmOGY0Y2FkMjMy",
    "NGQ2NWJiMTIzNDFhYWIyOTUxMTg2NDBmKSBUagpFVApRCnEKMC4xIDAuMjIgMC4zOCByZwpCVAovRjMgOC41IFRmCjQ2IDEz",
    "Ny41IFRkCihUbyB2ZXJpZnkgdGhpcyByZXBvcnQgb2ZmbGluZSwgcnVuOiB6ZWNhdWRpdCB2ZXJpZnktcmVwb3J0IC0tcmVw",
    "b3J0KSBUagpFVApRCnEKMC4xIDAuMjIgMC4zOCByZwpCVAovRjMgOC41IFRmCjQ2IDEyNS41IFRkCiguL3JlcG9ydHNfb3V0",
    "L2F1ZGl0X3JlcG9ydC5qc29uKSBUagpFVApRCnEKMC44MiAwLjg0IDAuODggUkcKMC41IHcKNDYgNDAgbQo1NDkgNDAgbApT",
    "CjAuNDIgMC40NSAwLjUgcmcKQlQKL0YxIDggVGYKNDYgMjggVGQKKFplY0F1ZGl0IExvY2FsLUZpcnN0IFZlcmlmaWFibGUg",
    "RG9uYXRpb24gQXVkaXQgUmVwb3J0ICB8ICBQYWdlIDIgb2YgMikgVGoKRVQKUQplbmRzdHJlYW0KZW5kb2JqCgp4cmVmCjAg",
    "MTAKMDAwMDAwMDAwMCA2NTUzNSBmDQowMDAwMDAwMDE2IDAwMDAwIG4NCjAwMDAwMDAwNzAgMDAwMDAgbg0KMDAwMDAwMDE0",
    "MCAwMDAwMCBuDQowMDAwMDAwMjE3IDAwMDAwIG4NCjAwMDAwMDAyOTkgMDAwMDAgbg0KMDAwMDAwMDM3NCAwMDAwMCBuDQow",
    "MDAwMDAwNTU5IDAwMDAwIG4NCjAwMDAwMDgwODggMDAwMDAgbg0KMDAwMDAwODI3MyAwMDAwMCBuDQp0cmFpbGVyCjw8CiAg",
    "L1NpemUgMTAKICAvUm9vdCAxIDAgUgo+PgpzdGFydHhyZWYKMTU2MTcKJSVFT0Y="
  ].join(""), "base64"));

  const resClean = await api.verifyAuditBundle({
    jsonBytes: enc.encode(cleanJson),
    csvBytes: enc.encode(cleanCsv),
    pdfBytes: cleanPdf,
    expectedPubkeyText: cleanPub
  });
  assert.equal(resClean.valid, true, "real Rust-exported clean 1.2.0 bundle must verify");
  assert.equal(resClean.statusCode, "VALID_PINNED");
  assert.equal(resClean.statusLevel, "pass");
  assert.equal(resClean.hasScanWarnings, false);
  assert.ok(hasCheck(resClean, "Scan Integrity (Schema 1.2.0)", "PASS"));

  // Real Rust-exported warned schema 1.2.0 bundle (quarantine + Sapling override).
  const warnPub = "f9d19f8712b5448ec3555c15e3cd549b4befd5aaebd16803d167ca877fb8eb13";
  const warnJson = "{\n  \"metadata\": {\n    \"tool_name\": \"zecaudit\",\n    \"tool_version\": \"0.3.0\",\n    \"report_schema_version\": \"1.2.0\",\n    \"report_id\": \"zecaudit-5e53a6a7-f2e7-4d9c-bb76-ee36d3d2fb5b\",\n    \"signing_key_fingerprint\": \"56790c54bfe3c74b\",\n    \"network\": \"testnet\",\n    \"start_height\": 1,\n    \"end_height\": 100,\n    \"scanned_height_range\": \"1..=100\",\n    \"scanned_ranges\": [\n      \"1..=100\"\n    ],\n    \"unscanned_gaps\": [],\n    \"coverage_complete\": true,\n    \"min_confirmations_applied\": 1,\n    \"excluded_unconfirmed_count\": 0,\n    \"end_block_hash\": \"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\",\n    \"transparent_gap_limit\": 20,\n    \"latest_scan_run_id\": 1,\n    \"latest_scan_at_utc\": \"2023-11-14T22:13:20Z\",\n    \"total_scan_runs\": 1,\n    \"memos_included\": false,\n    \"generated_at_utc\": \"2026-12-22T21:28:54Z\",\n    \"pool_coverage\": {\n      \"transparent\": {\n        \"status\": \"scanned\",\n        \"scanned_ranges\": [\n          \"1..=100\"\n        ]\n      },\n      \"sapling\": {\n        \"status\": \"scanned\",\n        \"scanned_ranges\": [\n          \"1..=100\"\n        ]\n      },\n      \"orchard\": {\n        \"status\": \"scanned\",\n        \"scanned_ranges\": [\n          \"1..=100\"\n        ]\n      },\n      \"ironwood\": {\n        \"status\": \"scanned\",\n        \"scanned_ranges\": [\n          \"1..=100\"\n        ]\n      }\n    },\n    \"missing_prev_hash_override\": {\n      \"used\": false,\n      \"affected_scan_runs\": 0,\n      \"missing_prev_hash_blocks\": 0\n    },\n    \"scan_integrity\": {\n      \"quarantine\": {\n        \"transparent_stream_incomplete\": true,\n        \"quarantined_txs\": 2,\n        \"affected_scan_runs\": 1,\n        \"affected_height_ranges\": [\n          \"1..=100\"\n        ]\n      },\n      \"sapling_activation_override\": {\n        \"used\": true,\n        \"affected_scan_runs\": 1,\n        \"expected_height\": 280000,\n        \"reported_heights\": [\n          123\n        ]\n      }\n    }\n  },\n  \"methodology_and_limitations\": {\n    \"verification_scope\": \"All shielded notes across Sapling, Orchard, and Ironwood (NU6.3) were detected locally via trial decryption using a read-only Unified Incoming Viewing Key (UIVK). Transparent external p2pkh receiving addresses (m/44'/133'/account'/0/i) were derived locally in consecutive dynamic gap-limit batches and queried against the local Zaino gRPC indexer until a full empty batch was observed. No seed phrase or spending key was ever requested, and no viewing key material was logged, persisted in SQLite, or transmitted over any network.\",\n    \"cryptographic_integrity\": \"Cryptographic Integrity: The Ed25519 signatures and SHA-256 digests (payload_sha256, csv_sha256, and bundle_manifest.payload.pdf_sha256) prove only that audit_report.json, audit_report.csv, and audit_report.pdf have not been altered since they were signed by the holder of the Ed25519 signing key. A VALID verification result confirms tamper-evidence of the exported artifacts, not independent blockchain attestation.\",\n    \"data_completeness\": \"Data Completeness: The signature does not by itself prove that all historical donations to the wallet are included. Completeness depends on scanning from the true wallet creation (birthday) height through the target end height (see metadata.scanned_height_range) using a trustworthy, fully synced Zaino indexer, and on all transparent receipts occurring within consecutive dynamic gap-limit batches (metadata.transparent_gap_limit reflects the minimum effective gap limit across all covered heights, while latest_scan_run_id and latest_scan_at_utc refer to the latest scan run covering end_height). Export fails closed if any stored donation falls outside metadata.scanned_ranges. When present, metadata.missing_prev_hash_override reports totals across recorded surviving scan runs contributing to covered height intervals (counts may still reflect overlapping rescans), while unrecorded_scan_runs discloses contributing runs lacking recorded override metadata (omitting missing_prev_hash_override means no contributing run recorded override metadata, never that the override was unused). When present, metadata.scan_integrity aggregates transparent quarantine counts/ranges and Sapling activation override provenance across recorded surviving scan runs contributing to covered height intervals (omitting metadata.scan_integrity or reporting unrecorded_scan_runs > 0 means scan integrity was not fully recorded, never that no quarantine or override occurred).\",\n    \"shielded_pool_limitations\": \"Zcash shielded pools (Sapling, Orchard, and Ironwood) cryptographically conceal sender addresses and funding provenance on-chain. An Incoming Viewing Key proves receipt of confirmed funds and exact amounts, but cannot cryptographically identify the sender or source pool for shielded transactions or shielded-to-transparent deshielding outputs. Such transactions are explicitly labeled as 'Insufficient information / Unverifiable' with sender_identified set to false. Any decrypted memo text is self-declared free text from the sender (not cryptographic proof of identity) and is redacted by default unless --include-memos is explicitly enabled.\",\n    \"classification_definitions\": [\n      {\n        \"label\": \"No automated risk flags triggered (not an AML/compliance clearance)\",\n        \"meaning\": \"Observable transparent inputs or coinbase origins were inspected with no automated risk flags triggered in local verification scope. This is NOT an AML, KYC, or legal compliance clearance, and real-world identity cannot be established from chain data alone.\"\n      },\n      {\n        \"label\": \"Potential risk indicators detected\",\n        \"meaning\": \"Observable on-chain data triggered a locally configured review indicator requiring manual compliance follow-up.\"\n      },\n      {\n        \"label\": \"High-risk association detected\",\n        \"meaning\": \"Observable transparent input data matched a verified high-risk indicator under local screening rules.\"\n      },\n      {\n        \"label\": \"Insufficient information / Unverifiable\",\n        \"meaning\": \"Sender address or funding provenance is cryptographically hidden (e.g., Sapling, Orchard, Ironwood, or shielded-funded transparent output) and cannot be verified from viewing keys alone.\"\n      }\n    ]\n  },\n  \"summary\": {\n    \"transparent\": {\n      \"count\": 0,\n      \"total_zat\": 0,\n      \"total_zec\": \"0.00000000\"\n    },\n    \"sapling\": {\n      \"count\": 0,\n      \"total_zat\": 0,\n      \"total_zec\": \"0.00000000\"\n    },\n    \"orchard\": {\n      \"count\": 0,\n      \"total_zat\": 0,\n      \"total_zec\": \"0.00000000\"\n    },\n    \"ironwood\": {\n      \"count\": 0,\n      \"total_zat\": 0,\n      \"total_zec\": \"0.00000000\"\n    },\n    \"total\": {\n      \"count\": 0,\n      \"total_zat\": 0,\n      \"total_zec\": \"0.00000000\"\n    }\n  },\n  \"payments\": [],\n  \"csv_sha256\": \"fcff491cab6463e64b307c75c11cba4653a5b8b82ae28534f5018e3d20e8be09\",\n  \"signature\": {\n    \"algorithm\": \"Ed25519\",\n    \"public_key_hex\": \"f9d19f8712b5448ec3555c15e3cd549b4befd5aaebd16803d167ca877fb8eb13\",\n    \"payload_sha256\": \"4ca11692b25c5f7746567262972c1c1492830677173b8d3c3741683a5eaf7605\",\n    \"signature_hex\": \"bd8d38772b1adf56bfb5c7a242283c1e4b9456fa85c64deec36cbd9eec12ce743a7f79bdef3222852ad99807f95e95e483692968392e3ec1bcaf212263ceb600\"\n  },\n  \"bundle_manifest\": {\n    \"payload\": {\n      \"bundle_schema_version\": \"1.2.0\",\n      \"report_id\": \"zecaudit-5e53a6a7-f2e7-4d9c-bb76-ee36d3d2fb5b\",\n      \"signing_key_fingerprint\": \"56790c54bfe3c74b\",\n      \"report_payload_sha256\": \"4ca11692b25c5f7746567262972c1c1492830677173b8d3c3741683a5eaf7605\",\n      \"report_signature_hex\": \"bd8d38772b1adf56bfb5c7a242283c1e4b9456fa85c64deec36cbd9eec12ce743a7f79bdef3222852ad99807f95e95e483692968392e3ec1bcaf212263ceb600\",\n      \"csv_sha256\": \"fcff491cab6463e64b307c75c11cba4653a5b8b82ae28534f5018e3d20e8be09\",\n      \"csv_bytes\": 182,\n      \"pdf_sha256\": \"8a170b0b7bcf1bf74f6e14b7efd0fb69425de77f4a8fefb306ac7dd7f901f5c4\",\n      \"pdf_bytes\": 15023\n    },\n    \"signature\": {\n      \"algorithm\": \"Ed25519\",\n      \"public_key_hex\": \"f9d19f8712b5448ec3555c15e3cd549b4befd5aaebd16803d167ca877fb8eb13\",\n      \"payload_sha256\": \"e485863561a393fcd740b6c3b103177104fec77b79e0e9d168c14668d4604f2f\",\n      \"signature_hex\": \"08944a8c958e90138d0da8c2562a7a6e3692b86b5ddefba1229032826f3acedbb2fcc54445ffdca34b68e13f5eb0ccbd81bab1900290e3b69c0a7f27a0e7a20d\"\n    }\n  }\n}\n";
  const warnCsv = "network,block_height,confirmations,txid,pool,output_index,amount_zat,amount_zec,detected,sender_identified,verification_status,risk_assessment,classification,limitations,memo_status\n";
  const warnPdf = new Uint8Array(Buffer.from([
    "JVBERi0xLjcKJYCAgIAKCjEgMCBvYmoKPDwKICAvVHlwZSAvQ2F0YWxvZwogIC9QYWdlcyAyIDAgUgo+PgplbmRvYmoKCjIg",
    "MCBvYmoKPDwKICAvVHlwZSAvUGFnZXMKICAvS2lkcyBbNiAwIFIgOCAwIFJdCiAgL0NvdW50IDIKPj4KZW5kb2JqCgozIDAg",
    "b2JqCjw8CiAgL1R5cGUgL0ZvbnQKICAvU3VidHlwZSAvVHlwZTEKICAvQmFzZUZvbnQgL0hlbHZldGljYQo+PgplbmRvYmoK",
    "CjQgMCBvYmoKPDwKICAvVHlwZSAvRm9udAogIC9TdWJ0eXBlIC9UeXBlMQogIC9CYXNlRm9udCAvSGVsdmV0aWNhLUJvbGQK",
    "Pj4KZW5kb2JqCgo1IDAgb2JqCjw8CiAgL1R5cGUgL0ZvbnQKICAvU3VidHlwZSAvVHlwZTEKICAvQmFzZUZvbnQgL0NvdXJp",
    "ZXIKPj4KZW5kb2JqCgo2IDAgb2JqCjw8CiAgL1R5cGUgL1BhZ2UKICAvTWVkaWFCb3ggWzAgMCA1OTUgODQyXQogIC9QYXJl",
    "bnQgMiAwIFIKICAvQ29udGVudHMgNyAwIFIKICAvUmVzb3VyY2VzIDw8CiAgICAvRm9udCA8PAogICAgICAvRjEgMyAwIFIK",
    "ICAgICAgL0YyIDQgMCBSCiAgICAgIC9GMyA1IDAgUgogICAgPj4KICA+Pgo+PgplbmRvYmoKCjcgMCBvYmoKPDwKICAvTGVu",
    "Z3RoIDcyODIKPj4Kc3RyZWFtCnEKMC4xIDAuMjIgMC4zOCByZwo0NiA3NTYgNTAzIDUyIHJlCmYKUQpxCjEgMSAxIHJnCkJU",
    "Ci9GMiAxNiBUZgo2MCA3ODYgVGQKKFplY0F1ZGl0IC0gVmVyaWZpYWJsZSBaY2FzaCBEb25hdGlvbiBBdWRpdCBSZXBvcnQp",
    "IFRqCkVUClEKcQowLjg0IDAuOSAwLjk2IHJnCkJUCi9GMSA5LjUgVGYKNjAgNzY4IFRkCihMb2NhbC1GaXJzdCBTZWxlY3Rp",
    "dmUgRGlzY2xvc3VyZSBSZXBvcnQgIHwgIE5ldHdvcms6IFRFU1RORVQgIHwgIFRvb2wgdjAuMy4wKSBUagpFVApRCnEKMC4x",
    "IDAuMjIgMC4zOCByZwpCVAovRjIgMTIgVGYKNDYgNzMwIFRkCigxLiBBdWRpdCBNZXRhZGF0YSkgVGoKRVQKUQpxCjAuNzUg",
    "MC44IDAuODggUkcKMC44IHcKNDYgNzI1IG0KNTQ5IDcyNSBsClMKUQpxCjAuMiAwLjIgMC4yIHJnCkJUCi9GMiA5LjUgVGYK",
    "NDYgNzExIFRkCihSZXBvcnQgSUQ6KSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YzIDkgVGYKMTkxIDcxMSBU",
    "ZAooemVjYXVkaXQtNWU1M2E2YTctZjJlNy00ZDljLWJiNzYtZWUzNmQzZDJmYjViKSBUagpFVApRCnEKMC4yIDAuMiAwLjIg",
    "cmcKQlQKL0YyIDkuNSBUZgo0NiA2OTcgVGQKKFNpZ25pbmcgS2V5IEZpbmdlcnByaW50OikgVGoKRVQKUQpxCjAuMTIgMC4x",
    "MiAwLjEyIHJnCkJUCi9GMyA5IFRmCjE5MSA2OTcgVGQKKDU2NzkwYzU0YmZlM2M3NGIpIFRqCkVUClEKcQowLjIgMC4yIDAu",
    "MiByZwpCVAovRjIgOS41IFRmCjQ2IDY4MyBUZAooVG9vbCAmIFNjaGVtYTopIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiBy",
    "ZwpCVAovRjEgOSBUZgoxOTEgNjgzIFRkCih6ZWNhdWRpdCB2MC4zLjAgKHNjaGVtYSAxLjIuMCkpIFRqCkVUClEKcQowLjIg",
    "MC4yIDAuMiByZwpCVAovRjIgOS41IFRmCjQ2IDY2OSBUZAooTmV0d29yazopIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiBy",
    "ZwpCVAovRjEgOSBUZgoxOTEgNjY5IFRkCih0ZXN0bmV0KSBUagpFVApRCnEKMC4yIDAuMiAwLjIgcmcKQlQKL0YyIDkuNSBU",
    "Zgo0NiA2NTUgVGQKKFNjYW5uZWQgSGVpZ2h0IFJhbmdlOikgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMSA5",
    "IFRmCjE5MSA2NTUgVGQKKDEuLj0xMDAgKGluY2x1c2l2ZSkpIFRqCkVUClEKcQowLjIgMC4yIDAuMiByZwpCVAovRjIgOS41",
    "IFRmCjQ2IDY0MSBUZAooQ292ZXJhZ2UgU3RhdHVzOikgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMSA5IFRm",
    "CjE5MSA2NDEgVGQKKENvbXBsZXRlIChjb250aWd1b3VzIHNjYW5uZWQgcmFuZ2UpKSBUagpFVApRCnEKMC4yIDAuMiAwLjIg",
    "cmcKQlQKL0YyIDkuNSBUZgo0NiA2MjcgVGQKKENoYWluIENvbnRpbnVpdHk6KSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIg",
    "cmcKQlQKL0YxIDkgVGYKMTkxIDYyNyBUZAooU3RyaWN0IHByZXZfaGFzaCBjb250aW51aXR5IGVuZm9yY2VkIGFjcm9zcyBh",
    "bGwgcmVjb3JkZWQgcnVucykgVGoKRVQKUQpxCjAuNjggMC4xMiAwLjEyIHJnCkJUCi9GMiA5LjUgVGYKNDYgNjEzIFRkCihT",
    "Y2FuIEludGVncml0eTopIFRqCkVUClEKcQowLjY4IDAuMTIgMC4xMiByZwpCVAovRjIgOSBUZgoxOTEgNjEzIFRkCihXQVJO",
    "SU5HIC0gMiBxdWFyYW50aW5lZCB0cmFuc3BhcmVudCB0eChzKSBhY3Jvc3MgMSBydW4ocykpIFRqCkVUClEKcQowLjY4IDAu",
    "MTIgMC4xMiByZwpCVAovRjIgOSBUZgoxOTEgNTk5IFRkCigoMS4uPTEwMCk7IFdBUk5JTkcgLSBTYXBsaW5nIGFjdGl2YXRp",
    "b24gb3ZlcnJpZGUgdXNlZCBhY3Jvc3MgMSkgVGoKRVQKUQpxCjAuNjggMC4xMiAwLjEyIHJnCkJUCi9GMiA5IFRmCjE5MSA1",
    "ODUgVGQKKHJ1bihzKSAoZXhwZWN0ZWQgMjgwMDAwLCByZXBvcnRlZCAxMjMpKSBUagpFVApRCnEKMC4yIDAuMiAwLjIgcmcK",
    "QlQKL0YyIDkuNSBUZgo0NiA1NzEgVGQKKFBvb2wgQ292ZXJhZ2U6KSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQK",
    "L0YxIDkgVGYKMTkxIDU3MSBUZAooVDpzY2FubmVkIFM6c2Nhbm5lZCBPOnNjYW5uZWQgSTpzY2FubmVkKSBUagpFVApRCnEK",
    "MC4yIDAuMiAwLjIgcmcKQlQKL0YyIDkuNSBUZgo0NiA1NTcgVGQKKEVuZCBCbG9jayBIYXNoOikgVGoKRVQKUQpxCjAuMTIg",
    "MC4xMiAwLjEyIHJnCkJUCi9GMyA5IFRmCjE5MSA1NTcgVGQKKGNjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj",
    "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2MpIFRqCkVUClEKcQowLjIgMC4yIDAuMiByZwpCVAovRjIgOS41IFRmCjQ2",
    "IDU0MyBUZAooVHJhbnNwYXJlbnQgR2FwIExpbWl0OikgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMSA5IFRm",
    "CjE5MSA1NDMgVGQKKDIwIHAycGtoIGluZGljZXMgKG1pbiBlZmZlY3RpdmUgYWNyb3NzIGNvdmVyZWQgaGVpZ2h0cykpIFRq",
    "CkVUClEKcQowLjIgMC4yIDAuMiByZwpCVAovRjIgOS41IFRmCjQ2IDUyOSBUZAooVGlwIFNjYW4gUnVuOikgVGoKRVQKUQpx",
    "CjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMSA5IFRmCjE5MSA1MjkgVGQKKFJ1biAjMSBhdCAyMDIzLTExLTE0VDIyOjEzOjIw",
    "WiAoMSB0b3RhbCBydW5zKSkgVGoKRVQKUQpxCjAuMiAwLjIgMC4yIHJnCkJUCi9GMiA5LjUgVGYKNDYgNTE1IFRkCihNaW4g",
    "Q29uZmlybWF0aW9uczopIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjEgOSBUZgoxOTEgNTE1IFRkCigxIGJs",
    "b2NrKHMpICgwIGV4Y2x1ZGVkKSkgVGoKRVQKUQpxCjAuMiAwLjIgMC4yIHJnCkJUCi9GMiA5LjUgVGYKNDYgNTAxIFRkCihN",
    "ZW1vIERpc2Nsb3N1cmU6KSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YxIDkgVGYKMTkxIDUwMSBUZAooUmVk",
    "YWN0ZWQgYnkgZGVmYXVsdCAocGFzcyAtLWluY2x1ZGUtbWVtb3MgdG8gZGlzY2xvc2UpKSBUagpFVApRCnEKMC4yIDAuMiAw",
    "LjIgcmcKQlQKL0YyIDkuNSBUZgo0NiA0ODcgVGQKKFJlcG9ydCBHZW5lcmF0ZWQgKFVUQyk6KSBUagpFVApRCnEKMC4xMiAw",
    "LjEyIDAuMTIgcmcKQlQKL0YxIDkgVGYKMTkxIDQ4NyBUZAooMjAyNi0xMi0yMlQyMToyODo1NFopIFRqCkVUClEKcQowLjIg",
    "MC4yIDAuMiByZwpCVAovRjIgOS41IFRmCjQ2IDQ3MyBUZAooQ29uZmlybWF0aW9uIFNuYXBzaG90OikgVGoKRVQKUQpxCjAu",
    "MTIgMC4xMiAwLjEyIHJnCkJUCi9GMSA5IFRmCjE5MSA0NzMgVGQKKE1lYXN1cmVkIGF0IGVuZF9oZWlnaHQgMTAwIChub3Qg",
    "bGl2ZSBjaGFpbiB0aXApKSBUagpFVApRCnEKMC4xIDAuMjIgMC4zOCByZwpCVAovRjIgMTIgVGYKNDYgNDUxIFRkCigyLiBE",
    "b25hdGlvbiBTdW1tYXJ5IGJ5IFBvb2wpIFRqCkVUClEKcQowLjc1IDAuOCAwLjg4IFJHCjAuOCB3CjQ2IDQ0NiBtCjU0OSA0",
    "NDYgbApTClEKcQowLjkyIDAuOTQgMC45NyByZwo0NiA0MjggNTAzIDE4IHJlCmYKUQpxCjAuMSAwLjIyIDAuMzggcmcKQlQK",
    "L0YyIDkuNSBUZgo1NCA0MzMgVGQKKFZhbHVlIFBvb2wpIFRqCkVUClEKcQowLjEgMC4yMiAwLjM4IHJnCkJUCi9GMiA5LjUg",
    "VGYKMjIxIDQzMyBUZAooUGF5bWVudHMpIFRqCkVUClEKcQowLjEgMC4yMiAwLjM4IHJnCkJUCi9GMiA5LjUgVGYKMzAxIDQz",
    "MyBUZAooVG90YWwgKFpFQykpIFRqCkVUClEKcQowLjEgMC4yMiAwLjM4IHJnCkJUCi9GMiA5LjUgVGYKNDIxIDQzMyBUZAoo",
    "VG90YWwgKHphdG9zaGkpKSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YxIDkuNSBUZgo1NCA0MTUgVGQKKFRy",
    "YW5zcGFyZW50IChwMnBraCkpIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjMgOSBUZgoyMjEgNDE1IFRkCigw",
    "KSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YzIDkgVGYKMzAxIDQxNSBUZAooMC4wMDAwMDAwMCkgVGoKRVQK",
    "UQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMyA5IFRmCjQyMSA0MTUgVGQKKDApIFRqCkVUClEKcQowLjEyIDAuMTIgMC4x",
    "MiByZwpCVAovRjEgOS41IFRmCjU0IDM5NyBUZAooU2FwbGluZykgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9G",
    "MyA5IFRmCjIyMSAzOTcgVGQKKDApIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjMgOSBUZgozMDEgMzk3IFRk",
    "CigwLjAwMDAwMDAwKSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YzIDkgVGYKNDIxIDM5NyBUZAooMCkgVGoK",
    "RVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMSA5LjUgVGYKNTQgMzc5IFRkCihPcmNoYXJkKSBUagpFVApRCnEKMC4x",
    "MiAwLjEyIDAuMTIgcmcKQlQKL0YzIDkgVGYKMjIxIDM3OSBUZAooMCkgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJU",
    "Ci9GMyA5IFRmCjMwMSAzNzkgVGQKKDAuMDAwMDAwMDApIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjMgOSBU",
    "Zgo0MjEgMzc5IFRkCigwKSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YxIDkuNSBUZgo1NCAzNjEgVGQKKEly",
    "b253b29kIChOVTYuMykpIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjMgOSBUZgoyMjEgMzYxIFRkCigwKSBU",
    "agpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YzIDkgVGYKMzAxIDM2MSBUZAooMC4wMDAwMDAwMCkgVGoKRVQKUQpx",
    "CjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMyA5IFRmCjQyMSAzNjEgVGQKKDApIFRqCkVUClEKcQowLjQ1IDAuNSAwLjU4IFJH",
    "CjAuOCB3CjQ2IDM1NCBtCjU0OSAzNTQgbApTClEKcQowLjk1IDAuOTYgMC45OCByZwo0NiAzMzggNTAzIDE4IHJlCmYKUQpx",
    "CjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMiA5LjUgVGYKNTQgMzQzIFRkCihUT1RBTCkgVGoKRVQKUQpxCjAuMTIgMC4xMiAw",
    "LjEyIHJnCkJUCi9GMyA5IFRmCjIyMSAzNDMgVGQKKDApIFRqCkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjMgOSBU",
    "ZgozMDEgMzQzIFRkCigwLjAwMDAwMDAwKSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YzIDkgVGYKNDIxIDM0",
    "MyBUZAooMCkgVGoKRVQKUQpxCjAuMSAwLjIyIDAuMzggcmcKQlQKL0YyIDEyIFRmCjQ2IDMxMCBUZAooMy4gQ29uZmlybWVk",
    "IERvbmF0aW9ucykgVGoKRVQKUQpxCjAuNzUgMC44IDAuODggUkcKMC44IHcKNDYgMzA1IG0KNTQ5IDMwNSBsClMKUQpxCjAu",
    "MzIgMC4zNiAwLjQyIHJnCkJUCi9GMSA4LjUgVGYKNDYgMjkxIFRkCihOb3RlOiBDb25maXJtYXRpb24gY291bnRzIChDb25m",
    "KSByZWZsZWN0IGEgc25hcHNob3QgbWVhc3VyZWQgYXQgZW5kX2hlaWdodCAxMDAgYW5kIGRvIG5vdCB1cGRhdGUpIFRqCkVU",
    "ClEKcQowLjMyIDAuMzYgMC40MiByZwpCVAovRjEgOC41IFRmCjQ2IDI3OS41IFRkCihhdXRvbWF0aWNhbGx5IGFzIGxhdGVy",
    "IGJsb2NrcyBhcmUgbWluZWQuKSBUagpFVApRCnEKMC4yNSAwLjI1IDAuMjUgcmcKQlQKL0YxIDkuNSBUZgo0NiAyNjQgVGQK",
    "KE5vIGNvbmZpcm1lZCBkb25hdGlvbnMgd2VyZSByZWNvcmRlZCBmb3IgdGhlIHNjYW5uZWQgYmxvY2sgcmFuZ2UuKSBUagpF",
    "VApRCnEKMC4xIDAuMjIgMC4zOCByZwpCVAovRjIgMTIgVGYKNDYgMjM5IFRkCig0LiBNZXRob2RvbG9neSAmIENyeXB0b2dy",
    "YXBoaWMgTGltaXRhdGlvbnMpIFRqCkVUClEKcQowLjc1IDAuOCAwLjg4IFJHCjAuOCB3CjQ2IDIzNCBtCjU0OSAyMzQgbApT",
    "ClEKcQowLjE1IDAuMTUgMC4xNSByZwpCVAovRjIgOS41IFRmCjQ2IDIyMCBUZAooVmVyaWZpY2F0aW9uIFNjb3BlKSBUagpF",
    "VApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQKL0YxIDkgVGYKNDYgMjA3IFRkCihBbGwgc2hpZWxkZWQgbm90ZXMgYWNyb3Nz",
    "IFNhcGxpbmcsIE9yY2hhcmQsIGFuZCBJcm9ud29vZCAoTlU2LjMpIHdlcmUgZGV0ZWN0ZWQgbG9jYWxseSB2aWEpIFRqCkVU",
    "ClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBUZgo0NiAxOTQuNSBUZAoodHJpYWwgZGVjcnlwdGlvbiB1c2luZyBh",
    "IHJlYWQtb25seSBVbmlmaWVkIEluY29taW5nIFZpZXdpbmcgS2V5IChVSVZLKS4gVHJhbnNwYXJlbnQgZXh0ZXJuYWwpIFRq",
    "CkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBUZgo0NiAxODIgVGQKKHAycGtoIHJlY2VpdmluZyBhZGRyZXNz",
    "ZXMgKG0vNDQnLzEzMycvYWNjb3VudCcvMC9pKSB3ZXJlIGRlcml2ZWQgbG9jYWxseSBpbiBjb25zZWN1dGl2ZSkgVGoKRVQK",
    "UQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9GMSA5IFRmCjQ2IDE2OS41IFRkCihkeW5hbWljIGdhcC1saW1pdCBiYXRjaGVz",
    "IGFuZCBxdWVyaWVkIGFnYWluc3QgdGhlIGxvY2FsIFphaW5vIGdSUEMgaW5kZXhlciB1bnRpbCBhIGZ1bGwgZW1wdHkpIFRq",
    "CkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBUZgo0NiAxNTcgVGQKKGJhdGNoIHdhcyBvYnNlcnZlZC4gTm8g",
    "c2VlZCBwaHJhc2Ugb3Igc3BlbmRpbmcga2V5IHdhcyBldmVyIHJlcXVlc3RlZCwgYW5kIG5vIHZpZXdpbmcga2V5KSBUagpF",
    "VApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQKL0YxIDkgVGYKNDYgMTQ0LjUgVGQKKG1hdGVyaWFsIHdhcyBsb2dnZWQsIHBl",
    "cnNpc3RlZCBpbiBTUUxpdGUsIG9yIHRyYW5zbWl0dGVkIG92ZXIgYW55IG5ldHdvcmsuKSBUagpFVApRCnEKMC4xNSAwLjE1",
    "IDAuMTUgcmcKQlQKL0YyIDkuNSBUZgo0NiAxMjggVGQKKENyeXB0b2dyYXBoaWMgSW50ZWdyaXR5IHZzLiBEYXRhIENvbXBs",
    "ZXRlbmVzcykgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9GMSA5IFRmCjQ2IDExNSBUZAooQ3J5cHRvZ3JhcGhp",
    "YyBJbnRlZ3JpdHk6IFRoZSBFZDI1NTE5IHNpZ25hdHVyZXMgYW5kIFNIQS0yNTYgZGlnZXN0cyBcKHBheWxvYWRfc2hhMjU2",
    "LCkgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9GMSA5IFRmCjQ2IDEwMi41IFRkCihjc3Zfc2hhMjU2LCBhbmQg",
    "YnVuZGxlX21hbmlmZXN0LnBheWxvYWQucGRmX3NoYTI1NlwpIHByb3ZlIG9ubHkgdGhhdCBhdWRpdF9yZXBvcnQuanNvbiwp",
    "IFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBUZgo0NiA5MCBUZAooYXVkaXRfcmVwb3J0LmNzdiwgYW5k",
    "IGF1ZGl0X3JlcG9ydC5wZGYgaGF2ZSBub3QgYmVlbiBhbHRlcmVkIHNpbmNlIHRoZXkgd2VyZSBzaWduZWQgYnkgdGhlKSBU",
    "agpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQKL0YxIDkgVGYKNDYgNzcuNSBUZAooaG9sZGVyIG9mIHRoZSBFZDI1NTE5",
    "IHNpZ25pbmcga2V5LiBBIFZBTElEIHZlcmlmaWNhdGlvbiByZXN1bHQgY29uZmlybXMgdGFtcGVyLWV2aWRlbmNlIG9mIHRo",
    "ZSkgVGoKRVQKUQpxCjAuODIgMC44NCAwLjg4IFJHCjAuNSB3CjQ2IDQwIG0KNTQ5IDQwIGwKUwowLjQyIDAuNDUgMC41IHJn",
    "CkJUCi9GMSA4IFRmCjQ2IDI4IFRkCihaZWNBdWRpdCBMb2NhbC1GaXJzdCBWZXJpZmlhYmxlIERvbmF0aW9uIEF1ZGl0IFJl",
    "cG9ydCAgfCAgUGFnZSAxIG9mIDIpIFRqCkVUClEKZW5kc3RyZWFtCmVuZG9iagoKOCAwIG9iago8PAogIC9UeXBlIC9QYWdl",
    "CiAgL01lZGlhQm94IFswIDAgNTk1IDg0Ml0KICAvUGFyZW50IDIgMCBSCiAgL0NvbnRlbnRzIDkgMCBSCiAgL1Jlc291cmNl",
    "cyA8PAogICAgL0ZvbnQgPDwKICAgICAgL0YxIDMgMCBSCiAgICAgIC9GMiA0IDAgUgogICAgICAvRjMgNSAwIFIKICAgID4+",
    "CiAgPj4KPj4KZW5kb2JqCgo5IDAgb2JqCjw8CiAgL0xlbmd0aCA2NjE3Cj4+CnN0cmVhbQpxCjAuMTggMC4xOCAwLjE4IHJn",
    "CkJUCi9GMSA5IFRmCjQ2IDc5NCBUZAooZXhwb3J0ZWQgYXJ0aWZhY3RzLCBub3QgaW5kZXBlbmRlbnQgYmxvY2tjaGFpbiBh",
    "dHRlc3RhdGlvbi4pIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBUZgo0NiA3NzcuNSBUZAooRGF0YSBD",
    "b21wbGV0ZW5lc3M6IFRoZSBzaWduYXR1cmUgZG9lcyBub3QgYnkgaXRzZWxmIHByb3ZlIHRoYXQgYWxsIGhpc3RvcmljYWwg",
    "ZG9uYXRpb25zIHRvIHRoZSkgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9GMSA5IFRmCjQ2IDc2NSBUZAood2Fs",
    "bGV0IGFyZSBpbmNsdWRlZC4gQ29tcGxldGVuZXNzIGRlcGVuZHMgb24gc2Nhbm5pbmcgZnJvbSB0aGUgdHJ1ZSB3YWxsZXQg",
    "Y3JlYXRpb24gKGJpcnRoZGF5KSkgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9GMSA5IFRmCjQ2IDc1Mi41IFRk",
    "CihoZWlnaHQgdGhyb3VnaCB0aGUgdGFyZ2V0IGVuZCBoZWlnaHQgKHNlZSBtZXRhZGF0YS5zY2FubmVkX2hlaWdodF9yYW5n",
    "ZSkgdXNpbmcgYSB0cnVzdHdvcnRoeSwpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBUZgo0NiA3NDAg",
    "VGQKKGZ1bGx5IHN5bmNlZCBaYWlubyBpbmRleGVyLCBhbmQgb24gYWxsIHRyYW5zcGFyZW50IHJlY2VpcHRzIG9jY3Vycmlu",
    "ZyB3aXRoaW4gY29uc2VjdXRpdmUpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBUZgo0NiA3MjcuNSBU",
    "ZAooZHluYW1pYyBnYXAtbGltaXQgYmF0Y2hlcyBcKG1ldGFkYXRhLnRyYW5zcGFyZW50X2dhcF9saW1pdCByZWZsZWN0cyB0",
    "aGUgbWluaW11bSBlZmZlY3RpdmUgZ2FwKSBUagpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQKL0YxIDkgVGYKNDYgNzE1",
    "IFRkCihsaW1pdCBhY3Jvc3MgYWxsIGNvdmVyZWQgaGVpZ2h0cywgd2hpbGUgbGF0ZXN0X3NjYW5fcnVuX2lkIGFuZCBsYXRl",
    "c3Rfc2Nhbl9hdF91dGMgcmVmZXIgdG8gdGhlKSBUagpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQKL0YxIDkgVGYKNDYg",
    "NzAyLjUgVGQKKGxhdGVzdCBzY2FuIHJ1biBjb3ZlcmluZyBlbmRfaGVpZ2h0XCkuIEV4cG9ydCBmYWlscyBjbG9zZWQgaWYg",
    "YW55IHN0b3JlZCBkb25hdGlvbiBmYWxscyBvdXRzaWRlKSBUagpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQKL0YxIDkg",
    "VGYKNDYgNjkwIFRkCihtZXRhZGF0YS5zY2FubmVkX3Jhbmdlcy4gV2hlbiBwcmVzZW50LCBtZXRhZGF0YS5taXNzaW5nX3By",
    "ZXZfaGFzaF9vdmVycmlkZSByZXBvcnRzIHRvdGFscykgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9GMSA5IFRm",
    "CjQ2IDY3Ny41IFRkCihhY3Jvc3MgcmVjb3JkZWQgc3Vydml2aW5nIHNjYW4gcnVucyBjb250cmlidXRpbmcgdG8gY292ZXJl",
    "ZCBoZWlnaHQgaW50ZXJ2YWxzIFwoY291bnRzIG1heSBzdGlsbCkgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9G",
    "MSA5IFRmCjQ2IDY2NSBUZAoocmVmbGVjdCBvdmVybGFwcGluZyByZXNjYW5zXCksIHdoaWxlIHVucmVjb3JkZWRfc2Nhbl9y",
    "dW5zIGRpc2Nsb3NlcyBjb250cmlidXRpbmcgcnVucyBsYWNraW5nKSBUagpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQK",
    "L0YxIDkgVGYKNDYgNjUyLjUgVGQKKHJlY29yZGVkIG92ZXJyaWRlIG1ldGFkYXRhIFwob21pdHRpbmcgbWlzc2luZ19wcmV2",
    "X2hhc2hfb3ZlcnJpZGUgbWVhbnMgbm8gY29udHJpYnV0aW5nIHJ1bikgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJU",
    "Ci9GMSA5IFRmCjQ2IDY0MCBUZAoocmVjb3JkZWQgb3ZlcnJpZGUgbWV0YWRhdGEsIG5ldmVyIHRoYXQgdGhlIG92ZXJyaWRl",
    "IHdhcyB1bnVzZWRcKS4gV2hlbiBwcmVzZW50LCkgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9GMSA5IFRmCjQ2",
    "IDYyNy41IFRkCihtZXRhZGF0YS5zY2FuX2ludGVncml0eSBhZ2dyZWdhdGVzIHRyYW5zcGFyZW50IHF1YXJhbnRpbmUgY291",
    "bnRzL3JhbmdlcyBhbmQgU2FwbGluZyBhY3RpdmF0aW9uKSBUagpFVApRCnEKMC4xOCAwLjE4IDAuMTggcmcKQlQKL0YxIDkg",
    "VGYKNDYgNjE1IFRkCihvdmVycmlkZSBwcm92ZW5hbmNlIGFjcm9zcyByZWNvcmRlZCBzdXJ2aXZpbmcgc2NhbiBydW5zIGNv",
    "bnRyaWJ1dGluZyB0byBjb3ZlcmVkIGhlaWdodCkgVGoKRVQKUQpxCjAuMTggMC4xOCAwLjE4IHJnCkJUCi9GMSA5IFRmCjQ2",
    "IDYwMi41IFRkCihpbnRlcnZhbHMgXChvbWl0dGluZyBtZXRhZGF0YS5zY2FuX2ludGVncml0eSBvciByZXBvcnRpbmcgdW5y",
    "ZWNvcmRlZF9zY2FuX3J1bnMgPiAwIG1lYW5zIHNjYW4pIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAovRjEgOSBU",
    "Zgo0NiA1OTAgVGQKKGludGVncml0eSB3YXMgbm90IGZ1bGx5IHJlY29yZGVkLCBuZXZlciB0aGF0IG5vIHF1YXJhbnRpbmUg",
    "b3Igb3ZlcnJpZGUgb2NjdXJyZWRcKS4pIFRqCkVUClEKcQowLjE1IDAuMTUgMC4xNSByZwpCVAovRjIgOS41IFRmCjQ2IDU3",
    "My41IFRkCihTaGllbGRlZCBQb29sIFByaXZhY3kgTGltaXRhdGlvbnMpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpC",
    "VAovRjEgOSBUZgo0NiA1NjAuNSBUZAooWmNhc2ggc2hpZWxkZWQgcG9vbHMgKFNhcGxpbmcsIE9yY2hhcmQsIGFuZCBJcm9u",
    "d29vZCkgY3J5cHRvZ3JhcGhpY2FsbHkgY29uY2VhbCBzZW5kZXIpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpCVAov",
    "RjEgOSBUZgo0NiA1NDggVGQKKGFkZHJlc3NlcyBhbmQgZnVuZGluZyBwcm92ZW5hbmNlIG9uLWNoYWluLiBBbiBJbmNvbWlu",
    "ZyBWaWV3aW5nIEtleSBwcm92ZXMgcmVjZWlwdCBvZiBjb25maXJtZWQpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCByZwpC",
    "VAovRjEgOSBUZgo0NiA1MzUuNSBUZAooZnVuZHMgYW5kIGV4YWN0IGFtb3VudHMsIGJ1dCBjYW5ub3QgY3J5cHRvZ3JhcGhp",
    "Y2FsbHkgaWRlbnRpZnkgdGhlIHNlbmRlciBvciBzb3VyY2UgcG9vbCBmb3IpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCBy",
    "ZwpCVAovRjEgOSBUZgo0NiA1MjMgVGQKKHNoaWVsZGVkIHRyYW5zYWN0aW9ucyBvciBzaGllbGRlZC10by10cmFuc3BhcmVu",
    "dCBkZXNoaWVsZGluZyBvdXRwdXRzLiBTdWNoIHRyYW5zYWN0aW9ucyBhcmUpIFRqCkVUClEKcQowLjE4IDAuMTggMC4xOCBy",
    "ZwpCVAovRjEgOSBUZgo0NiA1MTAuNSBUZAooZXhwbGljaXRseSBsYWJlbGVkIGFzICdJbnN1ZmZpY2llbnQgaW5mb3JtYXRp",
    "b24gLyBVbnZlcmlmaWFibGUnIHdpdGggc2VuZGVyX2lkZW50aWZpZWQgc2V0IHRvKSBUagpFVApRCnEKMC4xOCAwLjE4IDAu",
    "MTggcmcKQlQKL0YxIDkgVGYKNDYgNDk4IFRkCihmYWxzZS4gQW55IGRlY3J5cHRlZCBtZW1vIHRleHQgaXMgc2VsZi1kZWNs",
    "YXJlZCBmcmVlIHRleHQgZnJvbSB0aGUgc2VuZGVyIFwobm90IGNyeXB0b2dyYXBoaWMpIFRqCkVUClEKcQowLjE4IDAuMTgg",
    "MC4xOCByZwpCVAovRjEgOSBUZgo0NiA0ODUuNSBUZAoocHJvb2Ygb2YgaWRlbnRpdHlcKSBhbmQgaXMgcmVkYWN0ZWQgYnkg",
    "ZGVmYXVsdCB1bmxlc3MgLS1pbmNsdWRlLW1lbW9zIGlzIGV4cGxpY2l0bHkgZW5hYmxlZC4pIFRqCkVUClEKcQowLjE1IDAu",
    "MTUgMC4xNSByZwpCVAovRjIgOS41IFRmCjQ2IDQ2OSBUZAooQ2xhc3NpZmljYXRpb24gRGVmaW5pdGlvbnMpIFRqCkVUClEK",
    "cQowLjIyIDAuMjIgMC4yMiByZwpCVAovRjEgOC41IFRmCjQ2IDQ1NiBUZAooLSBObyBhdXRvbWF0ZWQgcmlzayBmbGFncyB0",
    "cmlnZ2VyZWQgKG5vdCBhbiBBTUwvY29tcGxpYW5jZSBjbGVhcmFuY2UpOiBPYnNlcnZhYmxlIHRyYW5zcGFyZW50KSBUagpF",
    "VApRCnEKMC4yMiAwLjIyIDAuMjIgcmcKQlQKL0YxIDguNSBUZgo0NiA0NDQuNSBUZAooaW5wdXRzIG9yIGNvaW5iYXNlIG9y",
    "aWdpbnMgd2VyZSBpbnNwZWN0ZWQgd2l0aCBubyBhdXRvbWF0ZWQgcmlzayBmbGFncyB0cmlnZ2VyZWQgaW4gbG9jYWwpIFRq",
    "CkVUClEKcQowLjIyIDAuMjIgMC4yMiByZwpCVAovRjEgOC41IFRmCjQ2IDQzMyBUZAoodmVyaWZpY2F0aW9uIHNjb3BlLiBU",
    "aGlzIGlzIE5PVCBhbiBBTUwsIEtZQywgb3IgbGVnYWwgY29tcGxpYW5jZSBjbGVhcmFuY2UsIGFuZCByZWFsLXdvcmxkKSBU",
    "agpFVApRCnEKMC4yMiAwLjIyIDAuMjIgcmcKQlQKL0YxIDguNSBUZgo0NiA0MjEuNSBUZAooaWRlbnRpdHkgY2Fubm90IGJl",
    "IGVzdGFibGlzaGVkIGZyb20gY2hhaW4gZGF0YSBhbG9uZS4pIFRqCkVUClEKcQowLjIyIDAuMjIgMC4yMiByZwpCVAovRjEg",
    "OC41IFRmCjQ2IDQwNiBUZAooLSBQb3RlbnRpYWwgcmlzayBpbmRpY2F0b3JzIGRldGVjdGVkOiBPYnNlcnZhYmxlIG9uLWNo",
    "YWluIGRhdGEgdHJpZ2dlcmVkIGEgbG9jYWxseSBjb25maWd1cmVkKSBUagpFVApRCnEKMC4yMiAwLjIyIDAuMjIgcmcKQlQK",
    "L0YxIDguNSBUZgo0NiAzOTQuNSBUZAoocmV2aWV3IGluZGljYXRvciByZXF1aXJpbmcgbWFudWFsIGNvbXBsaWFuY2UgZm9s",
    "bG93LXVwLikgVGoKRVQKUQpxCjAuMjIgMC4yMiAwLjIyIHJnCkJUCi9GMSA4LjUgVGYKNDYgMzc5IFRkCigtIEhpZ2gtcmlz",
    "ayBhc3NvY2lhdGlvbiBkZXRlY3RlZDogT2JzZXJ2YWJsZSB0cmFuc3BhcmVudCBpbnB1dCBkYXRhIG1hdGNoZWQgYSB2ZXJp",
    "ZmllZCBoaWdoLXJpc2spIFRqCkVUClEKcQowLjIyIDAuMjIgMC4yMiByZwpCVAovRjEgOC41IFRmCjQ2IDM2Ny41IFRkCihp",
    "bmRpY2F0b3IgdW5kZXIgbG9jYWwgc2NyZWVuaW5nIHJ1bGVzLikgVGoKRVQKUQpxCjAuMjIgMC4yMiAwLjIyIHJnCkJUCi9G",
    "MSA4LjUgVGYKNDYgMzUyIFRkCigtIEluc3VmZmljaWVudCBpbmZvcm1hdGlvbiAvIFVudmVyaWZpYWJsZTogU2VuZGVyIGFk",
    "ZHJlc3Mgb3IgZnVuZGluZyBwcm92ZW5hbmNlIGlzKSBUagpFVApRCnEKMC4yMiAwLjIyIDAuMjIgcmcKQlQKL0YxIDguNSBU",
    "Zgo0NiAzNDAuNSBUZAooY3J5cHRvZ3JhcGhpY2FsbHkgaGlkZGVuIFwoZS5nLiwgU2FwbGluZywgT3JjaGFyZCwgSXJvbndv",
    "b2QsIG9yIHNoaWVsZGVkLWZ1bmRlZCB0cmFuc3BhcmVudCkgVGoKRVQKUQpxCjAuMjIgMC4yMiAwLjIyIHJnCkJUCi9GMSA4",
    "LjUgVGYKNDYgMzI5IFRkCihvdXRwdXRcKSBhbmQgY2Fubm90IGJlIHZlcmlmaWVkIGZyb20gdmlld2luZyBrZXlzIGFsb25l",
    "LikgVGoKRVQKUQpxCjAuMSAwLjIyIDAuMzggcmcKQlQKL0YyIDEyIFRmCjQ2IDMwNS41IFRkCig1LiBDcnlwdG9ncmFwaGlj",
    "IEludGVncml0eSAmIEVkMjU1MTkgU2lnbmF0dXJlKSBUagpFVApRCnEKMC43NSAwLjggMC44OCBSRwowLjggdwo0NiAzMDAu",
    "NSBtCjU0OSAzMDAuNSBsClMKUQpxCjAuMiAwLjIgMC4yIHJnCkJUCi9GMiA5LjUgVGYKNDYgMjg2LjUgVGQKKFNpZ25hdHVy",
    "ZSBBbGdvcml0aG06KSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YxIDkgVGYKMTkxIDI4Ni41IFRkCihFZDI1",
    "NTE5KSBUagpFVApRCnEKMC4yIDAuMiAwLjIgcmcKQlQKL0YyIDkuNSBUZgo0NiAyNzIuNSBUZAooUHVibGljIEtleSAoRWQy",
    "NTUxOSk6KSBUagpFVApRCnEKMC4xMiAwLjEyIDAuMTIgcmcKQlQKL0YzIDkgVGYKMTkxIDI3Mi41IFRkCihmOWQxOWY4NzEy",
    "YjU0NDhlYzM1NTVjMTVlM2NkNTQ5YjRiZWZkNWFhZWJkMTY4MDNkMTY3Y2E4NzdmYjhlYjEzKSBUagpFVApRCnEKMC4yIDAu",
    "MiAwLjIgcmcKQlQKL0YyIDkuNSBUZgo0NiAyNTguNSBUZAooUGF5bG9hZCBTSEEtMjU2OikgVGoKRVQKUQpxCjAuMTIgMC4x",
    "MiAwLjEyIHJnCkJUCi9GMyA5IFRmCjE5MSAyNTguNSBUZAooNGNhMTE2OTJiMjVjNWY3NzQ2NTY3MjYyOTcyYzFjMTQ5Mjgz",
    "MDY3NzE3M2I4ZDNjMzc0MTY4M2E1ZWFmNzYwNSkgVGoKRVQKUQpxCjAuMiAwLjIgMC4yIHJnCkJUCi9GMiA5LjUgVGYKNDYg",
    "MjQ0LjUgVGQKKENTViBTSEEtMjU2OikgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEyIHJnCkJUCi9GMyA5IFRmCjE5MSAyNDQu",
    "NSBUZAooZmNmZjQ5MWNhYjY0NjNlNjRiMzA3Yzc1YzExY2JhNDY1M2E1YjhiODJhZTI4NTM0ZjUwMThlM2QyMGU4YmUwOSkg",
    "VGoKRVQKUQpxCjAuMiAwLjIgMC4yIHJnCkJUCi9GMiA5LjUgVGYKNDYgMjMwLjUgVGQKKFNpZ25hdHVyZSAoaGV4KTopIFRq",
    "CkVUClEKcQowLjEyIDAuMTIgMC4xMiByZwpCVAovRjMgOC41IFRmCjE5MSAyMzAuNSBUZAooYmQ4ZDM4NzcyYjFhZGY1NmJm",
    "YjVjN2EyNDIyODNjMWU0Yjk0NTZmYTg1YzY0ZGVlYzM2Y2JkOWVlYzEyY2U3NCkgVGoKRVQKUQpxCjAuMTIgMC4xMiAwLjEy",
    "IHJnCkJUCi9GMyA4LjUgVGYKMTkxIDIxOC41IFRkCigzYTdmNzliZGVmMzIyMjg1MmFkOTk4MDdmOTVlOTVlNDgzNjkyOTY4",
    "MzkyZTNlYzFiY2FmMjEyMjYzY2ViNjAwKSBUagpFVApRCnEKMC4xIDAuMjIgMC4zOCByZwpCVAovRjMgOC41IFRmCjQ2IDIw",
    "MC41IFRkCihUbyB2ZXJpZnkgdGhpcyByZXBvcnQgb2ZmbGluZSwgcnVuOiB6ZWNhdWRpdCB2ZXJpZnktcmVwb3J0IC0tcmVw",
    "b3J0KSBUagpFVApRCnEKMC4xIDAuMjIgMC4zOCByZwpCVAovRjMgOC41IFRmCjQ2IDE4OC41IFRkCiguL3JlcG9ydHNfb3V0",
    "L2F1ZGl0X3JlcG9ydC5qc29uKSBUagpFVApRCnEKMC44MiAwLjg0IDAuODggUkcKMC41IHcKNDYgNDAgbQo1NDkgNDAgbApT",
    "CjAuNDIgMC40NSAwLjUgcmcKQlQKL0YxIDggVGYKNDYgMjggVGQKKFplY0F1ZGl0IExvY2FsLUZpcnN0IFZlcmlmaWFibGUg",
    "RG9uYXRpb24gQXVkaXQgUmVwb3J0ICB8ICBQYWdlIDIgb2YgMikgVGoKRVQKUQplbmRzdHJlYW0KZW5kb2JqCgp4cmVmCjAg",
    "MTAKMDAwMDAwMDAwMCA2NTUzNSBmDQowMDAwMDAwMDE2IDAwMDAwIG4NCjAwMDAwMDAwNzAgMDAwMDAgbg0KMDAwMDAwMDE0",
    "MCAwMDAwMCBuDQowMDAwMDAwMjE3IDAwMDAwIG4NCjAwMDAwMDAyOTkgMDAwMDAgbg0KMDAwMDAwMDM3NCAwMDAwMCBuDQow",
    "MDAwMDAwNTU5IDAwMDAwIG4NCjAwMDAwMDc4OTYgMDAwMDAgbg0KMDAwMDAwODA4MSAwMDAwMCBuDQp0cmFpbGVyCjw8CiAg",
    "L1NpemUgMTAKICAvUm9vdCAxIDAgUgo+PgpzdGFydHhyZWYKMTQ3NTMKJSVFT0Y="
  ].join(""), "base64"));

  const resWarnPinned = await api.verifyAuditBundle({
    jsonBytes: enc.encode(warnJson),
    csvBytes: enc.encode(warnCsv),
    pdfBytes: warnPdf,
    expectedPubkeyText: warnPub
  });
  assert.equal(resWarnPinned.valid, true, "real Rust-exported warned 1.2.0 bundle must verify with warn");
  assert.equal(resWarnPinned.statusCode, "VALID_PINNED_WITH_SCAN_WARNINGS");
  assert.equal(resWarnPinned.statusLevel, "warn");
  assert.equal(resWarnPinned.hasScanWarnings, true);
  assert.ok(hasCheck(resWarnPinned, "Scan Integrity (Schema 1.2.0)", "WARN"));
  assert.ok(resWarnPinned.warnings.some((w) => w.includes("quarantined")));
  assert.ok(resWarnPinned.warnings.some((w) => w.includes("280000") && w.includes("123")));

  // Orthogonal unpinned + warned state.
  const resWarnUnpinned = await api.verifyAuditBundle({
    jsonBytes: enc.encode(warnJson),
    csvBytes: enc.encode(warnCsv),
    pdfBytes: warnPdf
  });
  assert.equal(resWarnUnpinned.valid, true);
  assert.equal(resWarnUnpinned.statusCode, "VALID_UNPINNED_WITH_SCAN_WARNINGS");
  assert.equal(resWarnUnpinned.statusLevel, "warn");
  assert.equal(resWarnUnpinned.hasScanWarnings, true);

  // Orthogonal PDF-unverified + warned state.
  const resWarnNoPdf = await api.verifyAuditBundle({
    jsonBytes: enc.encode(warnJson),
    csvBytes: enc.encode(warnCsv),
    expectedPubkeyText: warnPub
  });
  assert.equal(resWarnNoPdf.statusCode, "VALID_PINNED_PDF_UNVERIFIED_WITH_SCAN_WARNINGS");
  assert.equal(resWarnNoPdf.statusLevel, "warn");

  // Orthogonal JSON-only + warned state.
  const resWarnJsonOnly = await api.verifyAuditBundle({
    jsonBytes: enc.encode(warnJson),
    expectedPubkeyText: warnPub,
    jsonOnly: true
  });
  assert.equal(resWarnJsonOnly.statusCode, "PARTIAL_JSON_ONLY_KEY_MATCH_SCAN_WARNINGS");
  assert.equal(resWarnJsonOnly.statusLevel, "warn");

  // DOM metadata grid displays scan_integrity status.
  await api.renderResults(resWarnPinned);
  const metaText = byId.get("metadata-grid").textContent;
  assert.ok(metaText.includes("quarantined=2"), `unexpected meta text: ${metaText}`);
  assert.ok(metaText.includes("sapling_override=USED"), `unexpected meta text: ${metaText}`);

  // Tampering scan_integrity breaks signature verification.
  const tamperedWarn = warnJson.replace('"quarantined_txs": 2', '"quarantined_txs": 0');
  assert.notEqual(tamperedWarn, warnJson);
  const resTampered = await api.verifyAuditBundle({
    jsonBytes: enc.encode(tamperedWarn),
    csvBytes: enc.encode(warnCsv),
    pdfBytes: warnPdf,
    expectedPubkeyText: warnPub
  });
  assert.equal(resTampered.valid, false);
});

test("issue8_issue22_schema120_consistency_absent_unrecorded_and_compat", async () => {
  const { api } = loadVerifierSandbox();
  const kp = generateEd25519Keypair();

  // 1. Clean 1.2.0 bundle verifies VALID_PINNED.
  const cleanB = buildSignedBundle(api, kp, { schemaVersion: "1.2.0" });
  const resClean = await api.verifyAuditBundle({
    jsonBytes: cleanB.jsonBytes,
    csvBytes: cleanB.csvBytes,
    pdfBytes: cleanB.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resClean.valid, true);
  assert.equal(resClean.statusCode, "VALID_PINNED");
  assert.equal(resClean.statusLevel, "pass");

  // 2. Absent metadata.scan_integrity on 1.2.0 -> WARN (silence is not cleanliness).
  const absentB = buildSignedBundle(api, kp, {
    schemaVersion: "1.2.0",
    metadataOverrides: { scan_integrity: undefined }
  });
  const resAbsent = await api.verifyAuditBundle({
    jsonBytes: absentB.jsonBytes,
    csvBytes: absentB.csvBytes,
    pdfBytes: absentB.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resAbsent.valid, true);
  assert.equal(resAbsent.statusCode, "VALID_PINNED_WITH_SCAN_WARNINGS");
  assert.equal(resAbsent.statusLevel, "warn");
  assert.ok(resAbsent.warnings.some((w) => w.includes("omits metadata.scan_integrity")));

  // 3. Partial unrecorded_scan_runs > 0 -> WARN.
  const unrecB = buildSignedBundle(api, kp, {
    schemaVersion: "1.2.0",
    metadataOverrides: {
      total_scan_runs: 2,
      scan_integrity: {
        quarantine: {
          transparent_stream_incomplete: false,
          quarantined_txs: 0,
          affected_scan_runs: 0
        },
        sapling_activation_override: {
          used: false,
          affected_scan_runs: 0
        },
        unrecorded_scan_runs: 1
      }
    }
  });
  const resUnrec = await api.verifyAuditBundle({
    jsonBytes: unrecB.jsonBytes,
    csvBytes: unrecB.csvBytes,
    pdfBytes: unrecB.pdfBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(resUnrec.valid, true);
  assert.equal(resUnrec.statusCode, "VALID_PINNED_WITH_SCAN_WARNINGS");
  assert.equal(resUnrec.statusLevel, "warn");

  // 4. Re-signed contradictory scan_integrity rejected.
  const badCases = [
    ["flag_true_zero_txs", 1, {
      quarantine: { transparent_stream_incomplete: true, quarantined_txs: 0, affected_scan_runs: 0 },
      sapling_activation_override: { used: false, affected_scan_runs: 0 }
    }],
    ["missing_ranges", 1, {
      quarantine: { transparent_stream_incomplete: true, quarantined_txs: 1, affected_scan_runs: 1 },
      sapling_activation_override: { used: false, affected_scan_runs: 0 }
    }],
    ["range_outside_coverage", 1, {
      quarantine: { transparent_stream_incomplete: true, quarantined_txs: 1, affected_scan_runs: 1, affected_height_ranges: ["1..=200"] },
      sapling_activation_override: { used: false, affected_scan_runs: 0 }
    }],
    ["adjacent_unmerged_ranges", 2, {
      quarantine: { transparent_stream_incomplete: true, quarantined_txs: 2, affected_scan_runs: 2, affected_height_ranges: ["1..=10", "11..=20"] },
      sapling_activation_override: { used: false, affected_scan_runs: 0 }
    }],
    ["sapling_used_equal_heights", 1, {
      quarantine: { transparent_stream_incomplete: false, quarantined_txs: 0, affected_scan_runs: 0 },
      sapling_activation_override: { used: true, affected_scan_runs: 1, expected_height: 280000, reported_heights: [280000] }
    }],
    ["sapling_used_missing_heights", 1, {
      quarantine: { transparent_stream_incomplete: false, quarantined_txs: 0, affected_scan_runs: 0 },
      sapling_activation_override: { used: true, affected_scan_runs: 1 }
    }],
    ["unrecorded_exceeds_total", 1, {
      quarantine: { transparent_stream_incomplete: true, quarantined_txs: 1, affected_scan_runs: 1, affected_height_ranges: ["1..=10"] },
      sapling_activation_override: { used: false, affected_scan_runs: 0 },
      unrecorded_scan_runs: 1
    }]
  ];
  for (const [label, totalRuns, badSi] of badCases) {
    const badB = buildSignedBundle(api, kp, {
      schemaVersion: "1.2.0",
      metadataOverrides: { total_scan_runs: totalRuns, scan_integrity: badSi }
    });
    const r = await api.verifyAuditBundle({
      jsonBytes: badB.jsonBytes,
      csvBytes: badB.csvBytes,
      pdfBytes: badB.pdfBytes,
      expectedPubkeyText: kp.pkHex
    });
    assert.equal(r.valid, false, `re-signed contradiction ${label} must fail`);
  }

  // 5. scan_integrity injected into 1.1.0 and 1.0.0 must be rejected.
  const injectedSi = {
    quarantine: { transparent_stream_incomplete: false, quarantined_txs: 0, affected_scan_runs: 0 },
    sapling_activation_override: { used: false, affected_scan_runs: 0 }
  };
  for (const schemaVer of ["1.0.0", "1.1.0"]) {
    const injB = buildSignedBundle(api, kp, {
      schemaVersion: schemaVer,
      metadataOverrides: { scan_integrity: injectedSi }
    });
    const r = await api.verifyAuditBundle({
      jsonBytes: injB.jsonBytes,
      csvBytes: injB.csvBytes,
      pdfBytes: schemaVer === "1.1.0" ? injB.pdfBytes : undefined,
      expectedPubkeyText: kp.pkHex
    });
    assert.equal(r.valid, false, `scan_integrity injected into ${schemaVer} must fail`);
  }

  // 6. Unknown schema version 1.3.0 must be rejected.
  const badVerB = buildSignedBundle(api, kp, { schemaVersion: "1.3.0" });
  const rBadVer = await api.verifyAuditBundle({
    jsonBytes: badVerB.jsonBytes,
    csvBytes: badVerB.csvBytes,
    expectedPubkeyText: kp.pkHex
  });
  assert.equal(rBadVer.valid, false);
});

async function main() {
  let passed = 0;
  for (const t of tests) {
    await t.fn();
    console.log(`PASS: ${t.name}`);
    passed++;
  }
  console.log(`\nOK: ${passed}/${tests.length} verifier functional tests passed`);
}

main().catch((err) => {
  console.error("FAIL:", err && err.stack ? err.stack : err);
  process.exit(1);
});
