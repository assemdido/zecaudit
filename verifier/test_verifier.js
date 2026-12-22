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
  if (schemaVersion === "1.1.0") {
    base.pool_coverage = {
      transparent: { status: "scanned", scanned_ranges: ["1..=110"] },
      sapling: { status: "scanned", scanned_ranges: ["1..=110"] },
      orchard: { status: "scanned", scanned_ranges: ["1..=110"] },
      ironwood: { status: "scanned", scanned_ranges: ["1..=110"] }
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
        missing_prev_hash_override: null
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

  if (schemaVersion === "1.1.0" && !opts.omitBundleManifest) {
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
