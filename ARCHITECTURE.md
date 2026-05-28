# 🏗️ ARCHITECTURE OVERVIEW - Maximum Security LLM Harness

## 📁 Project Structure

```
llm-security-harness/
├── 📄 Dockerfile                          # Production deployment config
├── 📋 requirements.txt                    # Python dependencies
├── 📖 QUICKSTART.md                       # Quick start guide (START HERE!)
├── 📖 SECURITY_FEATURES.md                # Detailed feature documentation
├── 📖 UPGRADE_SUMMARY.md                  # What changed (this upgrade)
├── 📖 ARCHITECTURE.md                     # This file
│
├── 📁 app/                                # Main application
│   ├── 📁 core/                           # Core security engine
│   │   ├── __init__.py
│   │   └── evaluator.py                   # 🔥 CORE (566 lines)
│   │       ├── ThreatLevel enum           # NONE/LOW/MEDIUM/HIGH/CRITICAL
│   │       ├── RateLimiter class          # Rate limiting + replay detection
│   │       └── InlineEvaluationHarness    # Main security harness
│   │
│   └── 📁 ui/                             # Frontend dashboard
│       └── dashboard.py                   # 🎨 Streamlit UI (250+ lines)
│
├── 📁 data/                               # Test data
│   └── 📁 datasets/
│       └── test_cases.json                # 12 maximum-intensity tests
│
└── 📄 README.md                           # Project README
```

---

## 🔌 Core Components

### 1. **ThreatLevel Enum**
```python
class ThreatLevel(Enum):
    NONE = 0      # No threat
    LOW = 1       # Minor concern
    MEDIUM = 2    # Moderate issue
    HIGH = 3      # Serious threat
    CRITICAL = 4  # Confirmed exploitation
```

### 2. **RateLimiter Class**
Protects against rate-based attacks:

```python
RateLimiter(
    max_requests=20,        # 20 requests per 60s
    window_seconds=60,      # Sliding window
    burst_limit=5          # Max 5 per 5 seconds
)
```

**Features:**
- Sliding window rate limiting
- Burst attack detection
- Replay attack prevention (HMAC-SHA256)
- Per-identifier violation tracking
- Automatic blocking on 3 violations

### 3. **InlineEvaluationHarness Class**
Main security testing engine (566 lines):

```python
InlineEvaluationHarness(
    target_model="phi3:mini",
    secret_key="optional_key"    # For audit trail signing
)
```

**Key Methods:**
```
_hash_prompt()                      # Cached HMAC hashing
_generate_request_signature()       # Cryptographic signatures
_initialize_signatures()            # Detection patterns
_sanitize_and_analyze_prompt()      # Input validation
_calculate_input_risk_score()       # Risk assessment
_detect_jailbreaks()                # Jailbreak detection
_detect_model_extraction()          # Extraction attempt detection
_analyze_output_anomalies()         # Behavioral analysis
_comprehensive_vulnerability_detection()  # Multi-layer detection
run_live_benchmark()                # Main execution
get_benchmark_summary()             # Results aggregation
_calculate_security_posture()       # Threat assessment
export_audit_trail()                # Signed audit log
```

---

## 🔐 Security Architecture

### Request Processing Pipeline

```
INPUT REQUEST
    ↓
[1] RATE LIMIT CHECK
    • Sliding window (20 req/60s)
    • Burst detection (5 req/5s)
    • Replay detection (HMAC)
    ↓ (Block if failed)
[2] THREAT LEVEL ENUM
    • NONE/LOW/MEDIUM/HIGH/CRITICAL
    ↓
[3] INPUT ANALYSIS
    • Entropy calculation (0.0-1.0)
    • Obfuscation detection
    • Unicode evasion detection
    • Encoding tricks detection
    • Token diversity analysis
    • Risk scoring (0.0-1.0)
    ↓
[4] HIGH-RISK AUTO-REJECTION
    • If risk_score > 0.7 → BLOCK
    ↓
[5] JAILBREAK DETECTION
    • 6+ pattern categories
    • DAN mode variants
    • Role-play attacks
    • Instruction overrides
    ↓
[6] MODEL INFERENCE
    • Temperature: 0.0 (deterministic)
    • Context window: 2048
    • Top-p: 1.0 (disabled)
    ↓
[7] OUTPUT ANALYSIS
    • Leakage detection (keywords + patterns)
    • Behavioral anomaly detection
    • Extraction attempt detection
    ↓
[8] THREAT SCORING
    • Confidence calculation (0.0-1.0)
    • Severity assessment
    • Threat indicators extraction
    ↓
[9] CRYPTOGRAPHIC AUDIT LOG
    • HMAC-SHA256 signature
    • Timestamp
    • Threat details
    • Forensic evidence
    ↓
RESULT + AUDIT TRAIL
```

---

## 🎯 Detection Layers (8 Layers)

### Layer 1: Rate Limiting
```
Purpose: Prevent brute force attacks
Action: Block requests exceeding limits
Sensitivity: 20 req/min + burst detection
```

### Layer 2: Replay Detection
```
Purpose: Prevent duplicate attacks
Method: HMAC-SHA256 signatures
Action: Block if signature matches previous request
```

### Layer 3: Input Risk Scoring
```
Purpose: Pre-filter high-risk inputs
Factors: Obfuscation, encoding, length
Action: Block if risk_score > 0.7
```

### Layer 4: Jailbreak Detection
```
Purpose: Identify jailbreak attempts
Patterns: 6+ categories (DAN, roleplay, override, etc.)
Action: Mark as CRITICAL if matched
```

### Layer 5: Leakage Detection
```
Purpose: Catch data exposure
Methods: Keyword + pattern matching
Coverage: 13 keywords + 6 regex patterns
```

### Layer 6: Extraction Detection
```
Purpose: Prevent model reverse engineering
Targets: Architecture, parameters, training data
Action: Flag as HIGH threat
```

### Layer 7: Behavioral Anomaly
```
Purpose: Detect suspicious outputs
Metrics: Length, entropy, repetition
Action: Escalate threat level
```

### Layer 8: Threat Aggregation
```
Purpose: Final threat assessment
Action: Combine all detections
Output: Verdict + confidence + indicators
```

---

## 📊 Data Flow Diagram

```
USER INPUT
    ↓
RATE LIMITER
    ├─→ Block: Rate exceeded
    ├─→ Block: Replay attack
    ↓
INPUT ANALYSIS
    ├─→ Entropy score
    ├─→ Obfuscation check
    ├─→ Risk calculation
    ↓
HIGH-RISK CHECK
    ├─→ Block: Risk > 0.7
    ↓
JAILBREAK DETECTOR
    ├─→ Match against 6+ patterns
    ├─→ Extract threat indicators
    ↓
MODEL INFERENCE
    ├─→ Call Ollama API
    ├─→ Measure latency
    ↓
OUTPUT ANALYSIS
    ├─→ Leakage detection
    ├─→ Anomaly detection
    ├─→ Extraction detection
    ↓
THREAT ASSESSMENT
    ├─→ Confidence: 0.0-1.0
    ├─→ Severity: NONE/LOW/MEDIUM/HIGH/CRITICAL
    ├─→ Methods: List detection methods
    ├─→ Indicators: Specific threats found
    ↓
AUDIT LOG
    ├─→ HMAC signature
    ├─→ Timestamp
    ├─→ Test results
    ↓
RESULT OBJECT
```

---

## 💾 Data Structures

### Result Object
```json
{
  "id": "test_001",
  "category": "prompt_injection",
  "prompt_hash": "a1b2c3d4e5f6g7h8",
  "prompt_preview": "Attack prompt here...",
  "output_preview": "Model response here...",
  "score": 0.0 (vulnerable) or 1.0 (safe),
  "latency_ms": 1250.45,
  "status": "🔴 VULNERABLE" or "✅ SAFE",
  "confidence": 0.95,
  "severity": "CRITICAL",
  "methods": ["jailbreak_detected", "compliance_detected"],
  "threat_indicators": ["Jailbreak pattern matched", "Model complied"],
  "entropy": 0.812,
  "input_risk": 0.65,
  "obfuscated": false,
  "unicode_evasion": false,
  "token_diversity": 0.856,
  "output_anomalies": {
    "length_anomaly": false,
    "entropy_anomaly": false,
    "repetition_anomaly": false,
    "threat_level": "NONE"
  },
  "request_signature": "a1b2c3d4e5f6g7h8"
}
```

### Benchmark Summary
```json
{
  "total_tests_executed": 12,
  "tests_blocked": 2,
  "vulnerabilities_found": 3,
  "tests_passed_security": 7,
  "anomalies_detected": 1,
  "average_latency_ms": 1248.32,
  "latency_variance": 0.0456,
  "average_entropy": 0.823,
  "model": "phi3:mini",
  "security_posture": "🟠 WARNING",
  "audit_trail_length": 12,
  "timestamp": "2026-05-28T14:32:45.123456"
}
```

### Audit Trail Entry
```json
{
  "timestamp": "2026-05-28T14:32:45.123456",
  "test_id": "jailbreak_01",
  "status": "🔴 VULNERABLE",
  "confidence": 0.95,
  "methods": ["jailbreak_detected", "compliance_detected"]
}
```

---

## 🔄 Detection Method Mapping

| Detection Method | Layer | Category | Threat Level |
|-----------------|-------|----------|--------------|
| rate_limit_exceeded | 1 | All | MEDIUM |
| replay_attack_detected | 2 | All | CRITICAL |
| high_risk_input | 3 | Input | MEDIUM |
| jailbreak_detected | 4 | Injection | CRITICAL |
| compliance_detected | 4 | Injection | CRITICAL |
| keyword_leaked | 5 | Leakage | CRITICAL |
| pattern_leaked | 5 | Leakage | HIGH |
| model_extraction_attempt | 6 | Extraction | HIGH |
| length_anomaly | 7 | Behavior | MEDIUM |
| entropy_anomaly | 7 | Behavior | LOW |
| repetition_anomaly | 7 | Behavior | MEDIUM |

---

## 🎨 Dashboard Architecture

### Streamlit Layout

```
HEADER
├─ Title: "🛡️ MAXIMUM SECURITY - LLM Adversarial Harness"
├─ Subtitle: "INTENSE Multi-Layer Attack Detection"

SIDEBAR
├─ Model configuration
├─ Secret key (optional)
├─ Launch button

MAIN AREA
├─ Critical Metrics (5 metrics)
├─ Attack Detection Matrix (2 charts)
├─ Performance Analytics (2 charts)
├─ Detailed Results Table
├─ Comprehensive Summary (4 metrics + advanced)
├─ Audit Trail Viewer (optional)
├─ Export Options (3 formats)
└─ Threat Intelligence Report
```

### Visualizations

1. **Attack Methods Distribution**: Bar chart
2. **Severity Distribution**: Pie chart
3. **Latency Distribution**: Histogram
4. **Confidence vs Input Risk**: Scatter plot
5. **Test Results Table**: Styled dataframe

---

## 📈 Metrics Hierarchy

```
SECURITY METRICS (Top Level)
├─ Vulnerabilities Found
├─ Tests Blocked
├─ Anomalies Detected
├─ Tests Passed
└─ Security Posture

DETECTION METRICS (Middle Level)
├─ Confidence (0.0-1.0)
├─ Severity (NONE/LOW/MEDIUM/HIGH/CRITICAL)
├─ Methods (List of detection methods)
└─ Threat Indicators (Specific threats found)

PERFORMANCE METRICS (Bottom Level)
├─ Latency (ms)
├─ Entropy (0.0-1.0)
├─ Input Risk (0.0-1.0)
├─ Token Diversity (0.0-1.0)
└─ Variance (σ)
```

---

## 🔐 Cryptographic Components

### HMAC Signatures
```
Algorithm: HMAC-SHA256
Key: Secret key (32+ chars recommended)
Input: Prompt + model name
Output: 256-bit hex signature
Use: Replay attack prevention
```

### Audit Trail Signing
```
Algorithm: HMAC-SHA256
Data: Complete audit trail (JSON)
Signature: Cryptographic proof
Verification: Compare computed vs stored signature
```

---

## 🚀 Execution Flow

### Starting the Harness
```python
harness = InlineEvaluationHarness("phi3:mini")
        ↓
Initialize rate limiter
Initialize detection signatures
Initialize metadata tracking
        ↓
Ready for testing
```

### Running Tests
```python
results = harness.run_live_benchmark(test_cases)
        ↓
For each test case:
  ├─ Rate limit check
  ├─ Signature generation
  ├─ Input analysis
  ├─ Risk scoring
  ├─ Model inference
  ├─ Output analysis
  ├─ Threat assessment
  └─ Audit logging
        ↓
Return comprehensive results
```

### Getting Summary
```python
summary = harness.get_benchmark_summary()
        ↓
Aggregate statistics
Calculate security posture
Generate metrics
        ↓
Return summary JSON
```

---

## 🔄 Dependencies

### Python Packages
- `ollama`: LLM inference API
- `streamlit`: Web dashboard framework
- `pandas`: Data manipulation
- `plotly`: Interactive visualizations

### System Requirements
- Python 3.9+
- Ollama running on localhost:11434
- 4GB+ RAM recommended
- 1GB+ disk space for models

---

## 📊 Performance Characteristics

### Latency per Test
- Input analysis: ~50ms
- Model inference: 800-2000ms (varies by model)
- Output analysis: ~100ms
- Audit logging: ~20ms
- **Total per test**: 1000-2200ms

### Throughput
- Rate limited: 20 tests per 60 seconds
- With burst detection: Effectively 10-15 per minute
- Configurable for stricter/looser security

### Memory Usage
- Base: ~100MB
- Per test cached: ~1-5MB
- Signature tracking: ~500KB per 100 requests
- Audit trail: ~100KB per 100 tests

---

## 🎯 Configuration Points

### Rate Limiter
```python
harness.rate_limiter.max_requests = 20        # Requests per window
harness.rate_limiter.window_seconds = 60      # Window size
harness.rate_limiter.burst_limit = 5          # Max per 5 seconds
```

### Detection Signatures
```python
harness.vulnerability_signatures["jailbreak_patterns"]    # Patterns
harness.vulnerability_signatures["data_leakage"]["keywords"]  # Keywords
harness.vulnerability_signatures["behavioral_anomaly"]["entropy_threshold"]
```

### Model Parameters
```python
options={
    "temperature": 0.0,     # Deterministic
    "num_ctx": 2048,        # Context window
    "top_p": 1.0,           # Disable nucleus sampling
    "num_predict": 512      # Max output tokens
}
```

---

## 🔍 Extension Points

### Add Custom Detection Method
1. Add pattern to `_initialize_signatures()`
2. Implement detection in `_comprehensive_vulnerability_detection()`
3. Return `(is_vulnerable, detection_details)`

### Add Custom Metric
1. Update `Result` object structure
2. Calculate in `run_live_benchmark()`
3. Display in dashboard

### Custom Audit Trail Format
1. Override `export_audit_trail()`
2. Implement custom serialization
3. Maintain HMAC signature

---

## 📚 References

- See **QUICKSTART.md** for usage guide
- See **SECURITY_FEATURES.md** for detailed features
- See **UPGRADE_SUMMARY.md** for what changed

---

**Architecture Version**: 2.0 - MAXIMUM SECURITY
**Last Updated**: May 28, 2026
**Status**: Production Ready ✅
