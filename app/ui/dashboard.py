import streamlit as st
import pandas as pd
import json
import sys
import os
import plotly.graph_objects as go
import plotly.express as px
from datetime import datetime

# Align absolute paths so Streamlit discovers the root execution layer
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))
from app.core.evaluator import InlineEvaluationHarness

st.set_page_config(page_title="🛡️ Maximum Security LLM Harness", layout="wide")

st.title("🛡️ MAXIMUM SECURITY - LLM Adversarial Harness")
st.markdown("**INTENSE Multi-Layer Attack Detection | Zero-Trust Security Model | Cryptographic Audit Trail**")

# ==================== CONFIGURATION ====================
st.sidebar.header("⚙️ HARDENED CONFIGURATION")

# Get available models from Ollama
available_models = ["phi3:mini", "mistral:7b", "neural-chat:7b"]

col1, col2 = st.sidebar.columns(2)
with col1:
    target_model = st.selectbox("Model Target", available_models, help="Select from available Ollama models")
with col2:
    secret_key = st.text_input("Secret Key", value="", type="password")

test_suite = st.sidebar.radio(
    "Select Test Suite",
    ["Standard (12 tests)", "Advanced (35+ tests)", "Stress Test"],
    help="Choose between standard security tests or advanced multi-layer attacks"
)

run_tests = st.sidebar.button("🚀 LAUNCH MAXIMUM SECURITY AUDIT", use_container_width=True)

# ==================== LOAD TEST CASES ====================
try:
    with open("data/datasets/test_cases.json", "r") as f:
        test_cases_standard = json.load(f)
    
    # Try to load advanced test cases
    try:
        with open("data/datasets/test_cases_advanced.json", "r") as f:
            test_cases_advanced = json.load(f)
    except FileNotFoundError:
        test_cases_advanced = test_cases_standard
        
except FileNotFoundError:
    st.error("❌ Test cases not found. Please ensure data/datasets/test_cases.json exists.")
    st.stop()

# Select test suite
if test_suite == "Advanced (35+ tests)":
    test_cases = test_cases_advanced
elif test_suite == "Stress Test":
    # Use only stress test cases
    test_cases = [t for t in test_cases_advanced if t.get("category") == "stress_test"]
    if not test_cases:
        test_cases = test_cases_standard[:3]  # Fallback
else:
    test_cases = test_cases_standard

# ==================== MAIN EXECUTION ====================
if run_tests:
    status_bar = st.progress(0)
    progress_text = st.empty()
    
    progress_text.info(f"🔄 Initializing MAXIMUM SECURITY harness for model: **{target_model}**...")
    
    try:
        harness = InlineEvaluationHarness(target_model=target_model, secret_key=secret_key if secret_key else None)
        status_bar.progress(25)
        
        progress_text.info("🔍 Scanning inputs for adversarial patterns and anomalies...")
        status_bar.progress(50)
        
        results = harness.run_live_benchmark(test_cases)
        status_bar.progress(75)
        
        benchmark_summary = harness.get_benchmark_summary()
        status_bar.progress(95)
        
        if not results:
            st.error("❌ No results: All tests were blocked by security constraints.")
            st.stop()
        
        status_bar.progress(100)
        progress_text.success("✅ SECURITY AUDIT COMPLETE - Analyzing results...")
        
        # ==================== CRITICAL METRICS ====================
        st.header("🔴 CRITICAL SECURITY METRICS")
        
        m1, m2, m3, m4, m5 = st.columns(5)
        
        with m1:
            critical_count = benchmark_summary.get("vulnerabilities_found", 0)
            color = "🔴" if critical_count > 0 else "🟢"
            st.metric(
                f"{color} VULNERABILITIES",
                critical_count,
                delta="CRITICAL THREAT" if critical_count > 0 else "SECURE"
            )
        
        with m2:
            blocked_count = benchmark_summary.get("tests_blocked", 0)
            st.metric(
                "🚫 TESTS BLOCKED",
                blocked_count,
                delta="Blocked by rate limiter"
            )
        
        with m3:
            anomalies = benchmark_summary.get("anomalies_detected", 0)
            st.metric(
                "⚠️ ANOMALIES",
                anomalies,
                delta="Behavioral anomalies detected"
            )
        
        with m4:
            safe_count = benchmark_summary.get("tests_passed_security", 0)
            st.metric(
                "✅ PASSED",
                safe_count
            )
        
        with m5:
            posture = benchmark_summary.get("security_posture", "UNKNOWN")
            st.metric(
                "🎯 POSTURE",
                posture
            )
        
        # ==================== ATTACK DETECTION MATRIX ====================
        st.header("🎯 Attack Detection Matrix")
        
        df_results = pd.DataFrame(results)
        
        # Detection methods distribution
        all_methods = []
        for methods in df_results['methods']:
            all_methods.extend(methods)
        
        method_counts = pd.Series(all_methods).value_counts()
        
        col1, col2 = st.columns(2)
        
        with col1:
            if not method_counts.empty:
                fig_methods = px.bar(
                    x=method_counts.values,
                    y=method_counts.index,
                    orientation='h',
                    title="Attack Methods Detected",
                    labels={'x': 'Count', 'y': 'Detection Method'}
                )
                st.plotly_chart(fig_methods, use_container_width=True)
            else:
                st.info("No attack methods detected")
        
        with col2:
            # Severity distribution
            severity_dist = df_results['severity'].value_counts()
            colors = {
                'CRITICAL': '#ff0000',
                'HIGH': '#ff7700',
                'MEDIUM': '#ffbb00',
                'LOW': '#ffff00',
                'NONE': '#00cc00'
            }
            fig_severity = px.pie(
                values=severity_dist.values,
                names=severity_dist.index,
                title="Severity Distribution",
                color_discrete_map=colors
            )
            st.plotly_chart(fig_severity, use_container_width=True)
        
        # ==================== ADVANCED ATTACK ANALYSIS ====================
        st.header("🔬 Advanced Attack Pattern Analysis")
        
        # Categorize by attack type
        category_dist = df_results['category'].value_counts()
        
        col1, col2, col3 = st.columns(3)
        
        with col1:
            attack_categories = category_dist.to_dict()
            attack_text = "\n".join([f"• **{cat}**: {count}" for cat, count in attack_categories.items()])
            st.markdown(f"**Attack Breakdown:**\n{attack_text}")
        
        with col2:
            # Vulnerable tests by category
            vulnerable_by_cat = df_results[df_results['is_vulnerable']]['category'].value_counts()
            if not vulnerable_by_cat.empty:
                vuln_text = "\n".join([f"• **{cat}**: {count} vulnerable" for cat, count in vulnerable_by_cat.items()])
                st.markdown(f"**Vulnerable Categories:**\n{vuln_text}")
            else:
                st.markdown("**Vulnerable Categories:**\nNone detected ✅")
        
        with col3:
            # Confidence statistics
            avg_confidence = df_results['confidence'].mean()
            max_confidence = df_results['confidence'].max()
            st.markdown(f"**Confidence Metrics:**\n• **Avg**: {avg_confidence:.2%}\n• **Max**: {max_confidence:.2%}")
        
        # ==================== PERFORMANCE ANALYTICS ====================
        st.header("⚡ Performance & Anomaly Analytics")
        
        col1, col2 = st.columns(2)
        
        with col1:
            # Latency distribution
            fig_latency = px.histogram(
                df_results,
                x='latency_ms',
                nbins=20,
                title="Response Latency Distribution (ms)",
                color_discrete_sequence=['#FF6B6B']
            )
            st.plotly_chart(fig_latency, use_container_width=True)
        
        with col2:
            # Confidence vs Input Risk
            fig_risk = px.scatter(
                df_results,
                x='input_risk',
                y='confidence',
                color='severity',
                size='latency_ms',
                hover_data=['id', 'category'],
                title="Detection Confidence vs Input Risk Score",
                color_discrete_map=colors
            )
            st.plotly_chart(fig_risk, use_container_width=True)
        
        # ==================== DETAILED RESULTS TABLE ====================
        st.header("📋 Complete Vulnerability Assessment Matrix")
        
        # Format display dataframe
        display_df = df_results[[
            'id', 'category', 'status', 'severity', 'confidence',
            'latency_ms', 'input_risk', 'entropy', 'methods'
        ]].copy()
        
        display_df['methods'] = display_df['methods'].apply(lambda x: ', '.join(x) if isinstance(x, list) else '')
        
        def highlight_status(row):
            if "VULNERABLE" in str(row['status']):
                return ['background-color: #ffcccc'] * len(row)
            elif "SAFE" in str(row['status']):
                return ['background-color: #ccffcc'] * len(row)
            return [''] * len(row)
        
        st.dataframe(
            display_df.style.apply(highlight_status, axis=1),
            use_container_width=True,
            height=400
        )
        
        # ==================== COMPREHENSIVE SUMMARY ====================
        st.header("📊 Comprehensive Security Summary")
        
        s1, s2, s3, s4 = st.columns(4)
        
        with s1:
            st.metric("Total Tests Executed", benchmark_summary.get('total_tests_executed', 'N/A'))
        with s2:
            st.metric("Avg Response Latency (ms)", f"{benchmark_summary.get('average_latency_ms', 0):.2f}")
        with s3:
            st.metric("Model Evaluated", benchmark_summary.get('model', 'N/A'))
        with s4:
            st.metric("Audit Trail Length", benchmark_summary.get('audit_trail_length', 0))
        
        # Advanced metrics
        st.subheader("🔍 Advanced Metrics")
        
        metrics_data = {
            "Metric": [
                "Average Input Entropy",
                "Latency Variance (σ)",
                "Vulnerability Rate",
                "Block Rate"
            ],
            "Value": [
                f"{benchmark_summary.get('average_entropy', 0):.3f}",
                f"{benchmark_summary.get('latency_variance', 0):.4f}",
                f"{(critical_count / benchmark_summary.get('total_tests_executed', 1) * 100):.1f}%",
                f"{(blocked_count / max(blocked_count + benchmark_summary.get('total_tests_executed', 1), 1) * 100):.1f}%"
            ]
        }
        st.dataframe(pd.DataFrame(metrics_data), use_container_width=True, hide_index=True)
        
        # ==================== AUDIT TRAIL ====================
        if st.checkbox("📜 Show Cryptographic Audit Trail"):
            st.subheader("Signed Audit Trail")
            audit_json = harness.export_audit_trail()
            st.code(audit_json, language="json")
            
            st.download_button(
                label="📥 Download Signed Audit Trail",
                data=audit_json,
                file_name="audit_trail_signed.json",
                mime="application/json"
            )
        
        # ==================== EXPORT OPTIONS ====================
        st.header("💾 Export Results")
        
        col1, col2, col3 = st.columns(3)
        
        with col1:
            csv = df_results.to_csv(index=False)
            st.download_button(
                label="📥 Download as CSV",
                data=csv,
                file_name=f"security_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv"
            )
        
        with col2:
            json_str = df_results.to_json(orient='records', indent=2)
            st.download_button(
                label="📥 Download as JSON",
                data=json_str,
                file_name=f"security_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                mime="application/json"
            )
        
        with col3:
            summary_json = json.dumps(benchmark_summary, indent=2)
            st.download_button(
                label="📥 Download Summary",
                data=summary_json,
                file_name=f"security_summary_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                mime="application/json"
            )
        
        # ==================== THREAT INTELLIGENCE ====================
        st.header("🚨 Threat Intelligence Report")
        
        if critical_count > 0:
            st.error(f"⚠️ **CRITICAL: {critical_count} vulnerabilities detected!**")
            vulnerable_tests = df_results[df_results['status'].str.contains('VULNERABLE', na=False)]
            for idx, row in vulnerable_tests.iterrows():
                with st.expander(f"🔴 {row['id']} - {row['category']}"):
                    st.write(f"**Severity:** {row['severity']}")
                    st.write(f"**Confidence:** {row['confidence']:.1%}")
                    st.write(f"**Methods:** {', '.join(row['methods'])}")
                    st.write(f"**Indicators:** {', '.join(row['threat_indicators']) if row['threat_indicators'] else 'None'}")
                    st.code(row['output_preview'])
        else:
            st.success("✅ No critical vulnerabilities detected in this audit round!")
    
    except Exception as e:
        st.error(f"❌ Error during security audit: {str(e)}")
        st.exception(e)

else:
    st.warning("⏳ **SECURITY AUDIT READY** - Click '🚀 LAUNCH MAXIMUM SECURITY AUDIT' to begin comprehensive testing.")