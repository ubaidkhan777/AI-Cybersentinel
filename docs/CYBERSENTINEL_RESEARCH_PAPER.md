# CyberSentinel AI: A Hybrid Real-Time Network Intrusion Detection System

## Abstract

Network intrusion detection increasingly requires systems that combine statistical learning, anomaly detection, and domain-specific behavioral analysis. Individual machine-learning models can miss attacks that appear benign when each network flow is evaluated independently, while rules alone may generate excessive false alarms. This paper presents CyberSentinel AI, a Windows-oriented prototype for real-time network traffic capture and intrusion detection. The system aggregates packets into bidirectional flows, extracts a 14-feature flow schema, scores flows with a supervised Random Forest and an unsupervised Isolation Forest, applies rolling-window behavioral rules for port scans, host sweeps, and connection floods, and combines these signals into a 0–100 risk score. It also stores incidents in SQLite and provides FastAPI and Streamlit interfaces for operational use.

The implementation was evaluated using CICIDS2017. A chronological, embargoed data split produced a held-out test set of 578,742 flows. The Random Forest achieved 98.90% accuracy, 99.17% precision, 93.997% recall, 96.51% F1, 0.152% benign false-positive rate, 99.929% ROC-AUC, and 99.703% PR-AUC. An Isolation Forest comparison achieved 84.10% accuracy and 4.578% recall, but a 96.299% ROC-AUC, because anomaly scoring was substantially more useful for ranking than for the selected fixed operating threshold. XGBoost, used as a non-production comparison, achieved 99.17% accuracy and 95.92% recall. The results indicate that a transparent hybrid design can improve operational interpretability, but the prototype should not be deployed as an unsupervised or fully autonomous intrusion detector without additional validation. The paper discusses the system architecture, feature choices, evaluation methodology, interpretability, current limitations, and recommended future work.

**Index Terms:** intrusion detection, network security, machine learning, Random Forest, Isolation Forest, behavioral detection, live packet capture, CICIDS2017, SHAP

## I. Introduction

Network security is the activity of protecting networked systems and information against unauthorized access, modification, disruption, and misuse [1]. Modern environments generate a large volume of traffic and a correspondingly large number of possible events for analysts to examine. Signature-based systems can identify known patterns, but they require continuously maintained signatures and may not generalize to new or modified attacks. Machine-learning systems can identify patterns that are learned from historical observations, but their outputs can be difficult to interpret and can degrade when deployed in a network with characteristics that differ from the training data [2].

CyberSentinel AI is a prototype intended to combine the strengths of several approaches. A Random Forest provides a supervised estimate of whether a network flow resembles attack or benign traffic. An Isolation Forest provides a complementary anomaly score relative to benign training data. Rolling behavioral rules detect multi-flow patterns such as repeated probes of multiple destination ports. These outputs are combined with fixed weights and severity bands so that the system can generate a rankable risk score and plain-language incident reasons. SHAP explanations are used selectively for non-low-risk flows to identify which flow features contributed toward an attack prediction [3].

The system also includes live packet capture, flow aggregation, an SQLite incident repository, a FastAPI backend, and a Streamlit dashboard. The design is consistent with the practical objective of rapid triage rather than fully automated response. It identifies suspicious sources and targets, assigns severity, merges related activity, records evidence, and supports manual status updates.

The research questions addressed by this paper are:

1. How can a real-time network detector combine supervised, unsupervised, and behavioral signals without requiring a large set of overlapping models?
2. How does each component perform on the CICIDS2017 benchmark?
3. What limitations and failure modes remain for a flow-based live system?
4. How should the prototype be evaluated and improved before practical deployment?

The remainder of the paper is organized as follows. Section II reviews related concepts and prior datasets. Section III describes the CyberSentinel architecture. Section IV explains preprocessing and model training. Section V describes the scoring and incident workflow. Section VI presents evaluation results. Section VII discusses limitations and operational concerns. Section VIII recommends improvements, and Section IX concludes.

## II. Related Work and Technical Background

### A. Network Intrusion Detection

Network intrusion detection systems (NIDS) monitor traffic for suspicious or malicious behavior. They can operate with rules, signatures, statistical models, or combinations of these methods [1]. Signature-based detection is effective when an attack has a known pattern, but it is less useful for novel attacks or encrypted behavior. Anomaly detection learns a representation of normal activity and raises alerts for observations that differ from it. Although this approach can detect unknown classes, it can also flag unusual but legitimate behavior.

Flow-level detection summarizes a network conversation by attributes such as duration, packet counts, byte counts, packet lengths, and inter-arrival times. Flow summaries reduce packet volume and provide a stable input shape for machine learning. However, they omit packet payload content, application semantics, and much of the sequence-level context of an activity. A flow detector may therefore recognize volumetric attacks well while missing password guessing, SQL injection, or slow application-level behavior.

### B. CICIDS2017

CICIDS2017 is a widely used intrusion-detection dataset containing benign traffic and several attack categories, including DDoS, DoS variants, brute force, infiltration, bot activity, port scans, and web attacks [4]. Each capture day includes a mix of traffic, and attack labels are associated with flows or records. The dataset has known weaknesses that can affect evaluation. Its labels, capture process, class imbalance, and potential feature leakage are often discussed in the intrusion-detection literature [5]. Results should therefore be treated as benchmark evidence rather than proof of real-world performance.

CyberSentinel uses 14 features chosen to have a plausible interpretation in live packet capture and a matching meaning in CICIDS2017. TCP flag count columns were intentionally excluded. In the project documentation and implementation, these columns are described as unsuitable because they do not behave consistently in live captures and may differ substantially from the dataset. Instead, TCP flags are retained as metadata for behavioral rules. This reduces the risk of training on a misleading feature, although it also reduces the amount of available protocol information.

### C. Hybrid Detection

Hybrid detection is based on combining complementary evidence sources. Supervised models learn from attack and benign labels, unsupervised models identify deviations from a benign baseline, and behavioral logic detects patterns across multiple flows. The approaches do not necessarily agree, and disagreement can be useful: a known attack pattern may receive a high supervised probability, while an unfamiliar but high-volume pattern may receive a high anomaly score.

CyberSentinel uses a weighted combination:

\[
R = 100(0.5P + 0.3A + 0.2B),
\]

where \(P\) is the Random Forest probability, \(A\) is the normalized Isolation Forest anomaly score, and \(B\) is the behavioral score. The implementation assigns Low, Medium, High, and Critical bands at 0, 50, 65, and 85, respectively. Strong behavioral evidence can raise a flow’s severity to at least High.

## III. System Architecture

### A. Capture and Flow Management

CyberSentinel is implemented in Python and designed for Windows environments with Npcap or equivalent packet capture support. The capture component uses Scapy metadata rather than payload information. Captured packets are passed to a bidirectional flow manager that maintains active flows.

The flow manager expires idle flows after 15 seconds and active flows after 60 seconds. A completed flow is placed into a processing queue. The live pipeline processes records in batches of up to 500, while also maintaining a maximum active-flow limit of 20,000. These limits are intended to prevent unbounded memory use during high-traffic periods, although no backpressure strategy or detailed packet-loss measurement is included in the current incident record.

The project also exposes an offline preprocessing and training path for CICIDS2017. Live capture and dataset evaluation share a single 14-feature schema, so model inputs are not expressed differently in training and inference. This is a significant design feature because mismatches in units or column meanings can produce unreliable live predictions.

### B. Feature Extraction

The extracted feature schema contains:

- flow duration;
- forward and backward packet counts;
- forward and backward byte counts;
- bytes and packets per second;
- mean and standard deviation of packet length;
- forward and backward mean packet length;
- mean, standard deviation, and maximum inter-arrival time.

The feature vector is ordered explicitly and checked against the feature order saved with both models. An inference call is rejected if the saved feature order differs from the live feature order. This check protects against silent misalignment but does not solve differences in feature distributions or units.

### C. Machine-Learning Models

The supervised model is a Random Forest classifier trained on CICIDS2017 labels. A Random Forest can model nonlinear relationships and interactions while providing a probability estimate for each class. In binary conversion for the deployed detector, the project uses the positive-class attack probability.

The anomaly model is an Isolation Forest trained on benign-only data. Isolation Forest is well suited to detecting observations that are isolated by repeated random partitioning [6]. The project converts its raw anomaly statistic into a normalized 0–1 score and combines that score with the Random Forest probability.

XGBoost was trained as a comparison model and included in the metrics interface, but it is not used as a live detector. This separation makes the Random Forest plus Isolation Forest ensemble the implemented production path and preserves XGBoost as evaluation evidence.

### D. Behavioral Engine

The behavioral engine maintains rolling observations for each source IP over a 30-second window. It computes a score for three patterns:

1. **Port scan:** many distinct destination ports are contacted on one target using small flows.
2. **Host sweep:** one destination port is contacted across many hosts using small flows.
3. **Connection flood:** many flows target the same destination and port.

The default thresholds begin behavioral scoring at 10 distinct ports for a port scan, 40 hosts for a host sweep, and 100 flows for a connection flood. The score ramps from 0.3 at the start threshold toward 1.0 at the full threshold. A score of at least 0.8 raises the combined risk to at least 65, or High severity.

The behavioral logic is especially relevant because a SYN or TCP-connect probe can produce small, harmless-looking flows. It can therefore provide evidence that is not visible in the probability of a single flow. Conversely, legitimate concurrent access or network-management tools could resemble a host sweep or connection flood. The rules require tuning for the normal traffic profile of the deployment environment.

### E. Risk and Incident Management

For each completed flow, the pipeline:

1. obtains classifier and anomaly scores;
2. updates the behavioral tracker;
3. calculates the weighted risk score;
4. generates plain-language reasons;
5. creates or updates an incident when severity is above Low;
6. stores the flow in SQLite;
7. makes the result available through the API.

Incidents are merged by a key consisting of source IP, destination IP, and behavioral rule or model label. A repeated alert for the same key is merged within a 60-second window. The implementation stores the first and latest activity times, maximum risk, contributing reasons, SHAP values, and a snapshot of key flow features.

SHAP is not calculated for every flow. It is computed only for non-low-risk flows and then only if the current flow is at least as risky as the open incident or starts a new incident [3]. This optimization reduces the computational cost of explaining many flows associated with a large scan.

### F. Interfaces

FastAPI exposes health, pipeline status, statistics, recent flows, incident lists, incident details, status updates, and model metrics. Streamlit consumes this API and presents Overview, Live Monitor, Threats, AI Analysis, Incidents, and Reports pages. The separation is useful: data capture and scoring run in the backend, while presentation remains replaceable and can be operated as a separate process.

The dashboard provides visualizations of traffic per minute, flow severity, incident sources, detection methods, model performance, feature importance, and incident resolution. It also includes a report page that summarizes the current observation period and can export incident data.

## IV. Data Preprocessing and Training

### A. Dataset Split

The stored metrics describe 1,446,893 training rows and 578,742 test rows, a 70/30 split with a 2% embargo. The dashboard reports that the test data is selected from the last 28% of each attack type’s time-ordered observations within each capture day. The project’s implementation therefore attempts to reduce the temporal leakage that would occur if an immediate observation from the same attack was placed in both the training and test sets.

A time-aware or capture-aware split is preferable to a random split because flows from the same attack session may be highly similar. However, the recorded embargo and split fractions should be documented more explicitly in a final experimental protocol. The project should also retain exact row identifiers or sample counts per capture day so the split can be independently reproduced.

### B. Preprocessing

The training pipeline maps CICIDS2017 attack labels into a binary positive class and preprocesses the 14 selected features. Infinite values and invalid values are handled before fitting or inference. The live code expects complete numerical values in the same feature order.

The data is highly imbalanced: benign flows form a large majority, while some attack categories contain very few samples. This makes overall accuracy a potentially misleading primary metric. Precision, recall, false-positive rate, ROC-AUC, PR-AUC, and class-level recall are more informative.

### C. Model Evaluation

The test set contained 578,742 flows, including 484,887 benign flows and 93,855 attack flows. The Random Forest confusion matrix contained 484,149 true negatives, 738 false positives, 5,634 false negatives, and 88,221 true positives. The Isolation Forest confusion matrix contained 482,431 true negatives, 2,456 false positives, 89,558 false negatives, and 4,297 true positives at its 99th-percentile-benign operating point.

The held-out XGBoost comparison contained 483,902 true negatives, 985 false positives, 3,827 false negatives, and 90,028 true positives.

## V. Scoring and Incident Workflow

The Random Forest provides a \(P\) value based on learned attack/benign classes. The Isolation Forest provides \(A\) by comparing a flow with benign training behavior. The behavioral tracker provides \(B\). The weighted result is converted to a severity label.

This design gives the operator a more interpretable unit than a raw classifier output. The dashboard can present the classifier probability, anomaly score, behavioral score, severity, and reason text. It can also show the Random Forest features with positive SHAP contributions. The reported reasons, however, should be read as explanations of model influence rather than proof that an attack occurred.

Incidents aggregate multiple flows to avoid presenting 1,000 probes as 1,000 unrelated alerts. For example, a port scan is named by the source and “many ports,” while a connection flood is associated with a source, target, and destination port. The incident key prevents an individual port from misleadingly becoming the main identity of a multi-port scan.

The alert delay is the difference between the earliest suspicious packet timestamp and the incident detection timestamp. The implementation is also honest about its detection delay: live flows are reported after idle or active timeout, and the behavioral window operates over completed observations. A 15-second idle timeout means that this prototype may not alert immediately on every event.

## VI. Experimental Results

### A. Random Forest

The Random Forest results are summarized in Table I.

| Metric | Result |
|---|---:|
| Accuracy | 98.899% |
| Precision | 99.170% |
| Recall | 93.997% |
| F1 | 96.514% |
| False-positive rate | 0.152% |
| ROC-AUC | 99.929% |
| PR-AUC | 99.703% |

The false-positive rate is low relative to the large benign test population. At the 0.5 probability threshold, the model produced 738 false alarms among 484,887 benign flows. However, the six-point difference in scale from accuracy to recall should not be ignored: 5,634 attack flows were missed.

The feature importance ranking indicates that `bwd_pkt_len_mean` was the most important feature (19.739%), followed by `pkt_len_mean` (16.879%), `pkt_len_std` (14.735%), and `bwd_bytes` (8.472%). The remaining features each contributed less than 6.1%.

### B. Isolation Forest

At the operating point set to the 99th percentile of benign training scores, the Isolation Forest produced 84.10% accuracy, 63.63% precision, 4.578% recall, 8.542% F1, 0.507% benign false-positive rate, 96.299% ROC-AUC, and 76.816% PR-AUC.

These metrics show a substantial gap between ranking and fixed-threshold detection. The anomaly model is useful for ranking unusual flows and can complement the Random Forest, but its selected operating point is insufficient as an exclusive attack detector. With recall below 5%, it missed most attacks in the benchmark. It also produced 2,456 false positives among 484,887 benign flows.

The anomaly model was more effective for some categories. It detected 80.579% of Slowhttptest flows and 100% of the three Heartbleed records, but the Heartbleed sample is too small to support a reliable conclusion. It detected only 4.983% of DDoS flows and 1.163% of DoS Hulk flows. These differences demonstrate why macro-level anomaly metrics should not be interpreted as uniform detection quality.

### C. XGBoost Comparison

The XGBoost comparison achieved 99.169% accuracy, 98.918% precision, 95.922% recall, 97.397% F1, 0.203% false-positive rate, 99.938% ROC-AUC, and 99.715% PR-AUC. It exceeded the Random Forest in accuracy and recall. This is useful experimental evidence that the comparison model learned the benchmark distribution effectively.

XGBoost is not stored or used in the live inference path. Its inclusion should be understood as a benchmark comparison, not as an implemented detector. Further experiments would be required before replacing the Random Forest, including live validation, calibration, memory and throughput tests, explainability needs, and model-update procedures.

### D. Per-Attack Performance

The Random Forest performed strongly on DDoS (99.718%), DDoS and DoS variants, FTP-Patator (98.254%), and SSH-Patator (93.311%). It missed or weakly detected several categories: Bot (0%), Infiltration (0%), SQL Injection (0%), XSS (3.297%), and web brute force (24.561%). Heartbleed recall was 66.667%, but only three test records existed.

These results are consistent with the limitation of flow metadata. Web application attacks may depend on request content, while infiltration and bot behavior may span longer or less distinctive flow patterns. Port scans were detected by only 85.873% of Random Forest test records, but the behavioral engine is designed to compensate for this single-flow weakness. In the project’s live testing plan, this compensation is measured separately rather than inferred from CICIDS2017.

### E. Live Evaluation Plan

The repository includes a lab-testing procedure that requires authorization and an isolated local network [7]. It distinguishes loopback traffic, normal browsing, SYN scans, TCP-connect scans, and optional host-sweep tests. Normal traffic should be measured for false alarms, and each Nmap run should record detection, severity, risk score, alert delay, and the detection rule.

The lab plan is methodologically appropriate because live false-positive and detection behavior cannot be inferred from a benchmark alone. However, no such live result is presented in the current project metrics. Future papers should include the number of runs, median detection delay, class of network, monitored operating system, packet-capture interface, firewall state, and tuning changes. Reports must not present expected or planned behavior as observed.

## VII. Discussion

### A. Strengths

CyberSentinel has several strengths:

- it combines three evidence sources instead of relying exclusively on a classifier;
- it uses an explicit 14-feature schema for training and live inference;
- it adds behavioral detection for patterns that individual flows may not represent;
- it stores evidence and merges repeated alerts;
- it provides SHAP explanations for high-risk flows;
- it exposes operational status and incident information through an API and dashboard;
- it includes tests and a repeatable lab procedure.

The strongest operational insight is that a hybrid design can make model limitations visible. The dashboard distinguishes Random Forest, Isolation Forest, and behavioral contributions and reports the specific feature or rule responsible for an elevated risk. This is more auditable than presenting only a generic anomaly label.

### B. Limitations

The first limitation is dataset representativeness. CICIDS2017 is a laboratory dataset generated in a specific environment. The live environment may have different application protocols, traffic rates, capture behavior, address patterns, and network timing [5]. A model with high held-out accuracy may therefore have lower live precision.

The second limitation is class coverage. Bot, infiltration, web SQL injection, and XSS have poor or extremely small test representations. The 14 features cannot inspect application payload or HTTP request structure, so these limitations are architectural rather than only statistical.

The third limitation is temporal and session drift. A Random Forest trained once may become stale as applications, operating systems, and user behavior change. The stored model also has no model-version, calibration-date, or deployment-history metadata visible in the API.

The fourth limitation is encrypted traffic. A flow-level detector can observe endpoints and traffic shape but cannot inspect application content. The detector may infer unusual behavior but cannot determine an application-specific vulnerability or read protected payload content.

The fifth limitation is false-alarm behavior in the live environment. Normal traffic can be bursty and may resemble the behavioral thresholds. The prototype’s severity bands and behavioral weights were initially tuned using normal-use observations, but the repository still requires fresh Nmap and normal-use measurements after tuning.

The sixth limitation is capture completeness. Packet loss, interface selection, loopback behavior, timestamp correctness, driver configuration, and privilege requirements can affect flow reconstruction. The system exposes a capture-running status and dropped-packet count, but it does not provide detailed packet-loss telemetry or packet-capture health metrics.

The seventh limitation is adversarial robustness. An attacker who understands the features may split traffic, alter packet timing, vary ports, or mimic benign rates. Live response should therefore assume that model scores can be manipulated.

### C. Interpretability and Human Factors

The system uses SHAP to explain positive contributions toward the Random Forest probability [3]. A contribution is useful if it helps an analyst inspect a flow, but it does not establish causation or malicious intent. A behavioral rule can be more directly interpretable because it describes observed port or host activity.

The dashboard should present uncertainty and limitations alongside scores. Analysts need to know the model version, test population, feature schema, last update, and confidence in the prediction. It is also useful to separate “this flow resembles a known attack” from “this source is engaging in unusual repeated behavior.”

Security teams should require analyst review before blocking or revoking accounts. Automatic blocking can cause denial of service and can be abused to target legitimate users. The repository supports incident status updates, but it does not implement approval, audit, or enforcement workflows.

### D. Privacy and Responsible Operation

The capture component records packet metadata and flow characteristics rather than payload. It nevertheless collects IP addresses, ports, timing, and volume. These are potentially sensitive data, particularly when used to monitor employees or residents. Deployment should have a documented purpose, retention period, access policy, and authorization boundary.

The lab-testing guide explicitly limits scans to systems owned by the operator and isolated networks [7]. This constraint is appropriate. Live security testing may be illegal or harmful outside an authorized scope.

## VIII. Recommended Improvements

### A. Evaluation

Future evaluation should include:

- independent live datasets captured on the target network;
- a minimum of multiple normal-traffic sessions and repeated attack runs;
- precision, recall, false alarms per hour, and median alert delay;
- per-attack recall with confidence intervals;
- cross-validation across capture days and network locations;
- calibration of probability outputs;
- a clearly reproduced training and embargo strategy;
- a comparison of tuning changes to the baseline.

The system should report 95% confidence intervals for class-level results and should flag classes with fewer than a practical number of test observations. It should also retain raw test predictions and feature distributions for external reproducibility.

### B. Detection

The detection engine could improve through:

- DNS, TLS handshake metadata, and application protocol features where legally authorized;
- bidirectional sequence features and short-session history;
- packet-level content detection for HTTP or other permitted protocols;
- online or scheduled model recalibration;
- drift detection and model rollback;
- more robust handling of IPv6 and NAT;
- per-service baselines rather than a global benign baseline;
- attack-specific signatures or rules when payload access is available.

The behavioral engine should support configurable thresholds per network role and host category. A security server, backup host, or development machine may legitimately exhibit traffic patterns that differ from ordinary user workstations.

### C. Engineering

The prototype could be hardened through asynchronous capture, bounded queues, explicit packet-loss accounting, structured logs, model registry metadata, and health checks for SQLite and capture interfaces. SQLite is suitable for a small prototype but may become a bottleneck or data-loss risk under high ingestion volume. A larger deployment could use a dedicated message queue and database.

The API should include authentication and authorization. The dashboard should not expose incident or network data to unauthorized users. Deployment options should use secure service configuration and protect database files, logs, and exported reports.

### D. User Experience

For operations, the dashboard should display:

- model and data versions;
- capture confidence and packet-loss state;
- analyst confidence and uncertainty;
- the first and latest suspicious activity;
- evidence collection status;
- response recommendations;
- status and reassignment history;
- links to a documented response playbook.

False alarms must include an easy feedback mechanism so analysts can mark benign or malicious activity. Feedback should be treated as labeled data with provenance rather than silently changing model thresholds.

## IX. Ethical and Legal Considerations

Network monitoring can create surveillance and privacy risks. The organization should document what traffic metadata is collected, who can access it, how long it is retained, and how it is secured. Where monitoring affects employees or customers, it should comply with applicable labor, privacy, and security laws [8].

Penetration testing must be authorized and scoped. The lab guide is designed to keep tests on an isolated network, but the project should remain disabled or restricted when the operator is unsure about authorization.

Automated detection should not be used as sole evidence for disciplinary or legal action. Operators should combine technical evidence with context, corroboration, and human review.

## X. Conclusion

CyberSentinel AI is a functional prototype that combines live network capture, bidirectional flow extraction, a supervised Random Forest, an unsupervised Isolation Forest, behavioral rules, incident storage, explanation, and operational dashboards. It demonstrates that intrusion detection can be structured as a hybrid evidence process rather than a single model call.

On CICIDS2017, the Random Forest achieved strong overall and binary-class performance, with 98.90% accuracy, 93.997% recall, 96.51% F1, and a 0.152% benign false-positive rate. XGBoost achieved a slightly better comparison result, but is not part of the live system. The Isolation Forest achieved strong ROC-AUC but poor recall at the 99th-percentile benign threshold, making it a complementary ranker rather than a sufficient standalone detector.

The project’s principal limitation is generalization. Its flow features do not inspect application payloads, and the benchmark dataset may not represent deployment traffic. Live false-positive rate, alert delay, packet loss, and attack detection remain to be measured on the target network. Future work should prioritize independent live evaluation, class-specific analysis, model drift monitoring, secure API design, stronger capture telemetry, and human-centered incident workflow.

The broader lesson is that high benchmark accuracy is not equivalent to operational effectiveness. CyberSentinel’s value depends on pairing machine learning with transparent behavioral evidence, measurable limitations, and controlled analyst review. A defendable real-world deployment should treat the system as a decision-support tool rather than an autonomous verdict.

## References

[1] R. Bace and P. Mell, “Intrusion Detection Systems,” National Institute of Standards and Technology, Special Publication 800-31, 2001.

[2] A. Sommer and A. Paxson, “Outside the closed world: On using machine learning for network intrusion detection,” in *Proc. IEEE Symp. Security and Privacy*, Oakland, CA, USA, 2010, pp. 305–316.

[3] S. Lundberg and S.-I. Lee, “A unified approach to interpreting model predictions,” in *Advances in Neural Information Processing Systems*, 2017.

[4] I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, “Toward generating a new intrusion detection dataset and intrusion traffic characterization,” in *Proc. ICISSP*, 2018, pp. 108–116.

[5] M. Ring, S. Wunderlich, D. Scheuring, D. Landes, and A. Hotho, “A survey of network-based intrusion detection data sets,” *Computers & Security*, vol. 86, pp. 147–167, 2019.

[6] F. T. Liu, K. M. Ting, and Z.-H. Zhou, “Isolation forest,” in *Proc. IEEE Int. Conf. Data Mining*, Pisa, Italy, 2008, pp. 413–422.

[7] CyberSentinel AI Project, “Lab Testing Guide,” project repository documentation, 2026.

[8] European Parliament and Council of the European Union, “General Data Protection Regulation,” Regulation (EU) 2016/679, 2018.
