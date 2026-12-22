# NIDS Reality Check: Flow-Based Intrusion Detection under Corrected Labels, Unseen Networks and Unseen Attacks

*Draft. Tables and numbers are generated from the stored results.*

## Abstract

Machine learning detectors for network flows often report near-perfect scores on public datasets. Those scores usually come from a random split of one dataset, with published features and labels that are known to contain errors. We ask what remains when three things change: flows are rebuilt from the raw captures, labels follow a corrected rule set, and tests use attack families or networks that the model has not seen. We re-extract flows from CIC-IDS2017 and from 59 captures of CSE-CIC-IDS2018 with one exporter, repair two capture faults, remove exact duplicates, and compare six evaluation schemes. We test a decision tree, a random forest, XGBoost, an Isolation Forest and a small neural network, each with five seeds. We report detection at a false-positive rate of 0.1% twice: with a threshold read from the test set, and with a threshold carried over from validation data. XGBoost trained on CIC-IDS2017 finds 99.9% of attacks at 0.1% false positives on a random split. That falls to 29.9% on average when one attack family is hidden from training, 3.4% on the other public dataset and 0.4% on our own lab traffic. It stays at 94.4% on later days of the same dataset, whose new attacks are mostly DDoS. The same test on CSE-CIC-IDS2018, where the later attacks are also mostly DDoS, gives only 2.6%. Correcting the data did not lower the random-split score (99.4% with the published files, 99.9% after correction). With a threshold carried over from validation data, the false-positive rate in the other dataset was 0.2% to 9.6% instead of the planned 0.1%. The worst case was the decision tree trained on CSE-CIC-IDS2018: 9.6%, 96 times the plan, while it found 47.0% of the attacks. Code, labelling rules and generated tables are available with the project.

## 1. Introduction

A detection engineer who reads that a model reaches 99.9% wants to know one thing: will it work on my network? A random split cannot answer that. It places flows from the same attack run, the same tool and the same hosts in both the training and the test set. The model can then score well by recognising the recording.

Three problems are easy to confuse. First, the data can be wrong: flows are cut in the wrong place or carry the wrong label. Second, the test can be too easy: near-copies of training flows appear in the test set. Third, the metric can hide the cost: a high F1 score says little about the number of false alerts per day. This work addresses all three and runs the same models under each set of conditions. It does not isolate the effect of every single change.

Our contributions are practical:

- One pipeline that builds flows from the raw packets of two public datasets and a small lab recording, with the same exporter and the same features.
- Corrected labelling rules written as readable YAML files, checked against the counts of the authors who published them.
- Six evaluation schemes, from a flattering baseline to transfer between networks.
- Detection rates at a fixed false-alarm budget, including the false-positive rate that results when the threshold is chosen before the test data are seen.
- A record of the faults we found in captures and tools, because each one changed the flows without raising an error.

## 2. Related work

**Dataset errors.** Sharafaldin et al. [1] introduced CIC-IDS2017. Engelen et al. [2] later examined how it was built and found problems in traffic generation, flow construction, feature extraction and labelling. They state that more than 20 percent of the original traffic traces were reconstructed or relabelled. Liu et al. [3] extended this work to CSE-CIC-IDS2018 and published corrected datasets and labelling logic. Rosay et al. [4] built a different extractor and released LYCOS-IDS2017. Lanvin et al. [5] report further faults in CIC-IDS2017, including misordered packets, duplicated packets and attacks without a correct label.

**Corrected data need not lower scores.** With a random forest, Engelen et al. found no difference in the aggregated metrics after correction, but clear changes for single attack classes [2]. Rosay et al. report better performance on their corrected dataset [4]. Correct labels and a hard test are therefore separate questions, and we measure them separately.

**Flow exporters.** Pinto et al. [6] rebuilt UNSW-NB15 and CIC-IDS2017 with another exporter and found that the choice of exporter affects model performance. We hold the exporter constant across datasets for this reason. We use NFStream [7].

**Generalisation.** Cantone et al. [8] trained and tested four classifiers across CIC-IDS2017, CSE-CIC-IDS2018 and corrected versions of both. Results were nearly perfect within a dataset and mostly close to chance across datasets. Our cross-dataset scheme asks the same question with one exporter for both sides, and adds a fixed false-positive budget and a threshold chosen in advance. A recent preprint by Zaro [9] hides whole attack families of the corrected CIC-IDS2017 from training and reports a sharp drop in detection. Our leave-one-family-out scheme is close to that design.

## 3. Data

**CIC-IDS2017.** We use the raw captures of all five days (52 GB). They come from a public mirror, and their SHA-256 hashes are equal on two independent mirrors. We had no official hash to compare with.

**CSE-CIC-IDS2018** [10]. The raw archives hold one capture per host and are 38 to 59 GB each. We read 59 single-host captures from the AWS open data bucket with HTTP range requests and check the CRC of each one. The selection covers the attacked hosts plus four to five workstations per day. The day of 20 February and the LOIC-UDP flood are absent.

**Own lab.** Linux network namespaces share a bridge without an uplink. Scripted clients produce benign traffic. A separate namespace runs a port scan, password guessing against SSH, FTP and a web login, injection probes, Slowloris and an HTTP flood. The attack script writes the exact time window of each attack, and these windows become the labels.

UNSW-NB15 was planned. Its site was offline during the study, so it is not included.

### 3.1 Capture repair

Only the first 128 bytes of each packet are kept. The original packet length is preserved, so size features survive. Two faults are repaired before export:

1. **Duplicate packets.** Some capture points record a packet twice within microseconds. A byte-identical packet seen again within 100 microseconds is removed if it has a non-zero IP identifier.
2. **Zero length fields.** With segmentation offload, a host can record a large outgoing packet with an IPv4 total length of zero. NFStream drops such packets without a warning. We restore the length from the frame length.

### 3.2 Flow construction

NFStream 6.6.0 builds bidirectional IPv4 flows. The active timeout is 1800 s. The idle timeout is 60 s, chosen from flow counts before any model was trained on the re-extracted flows. At 120 s, about twelve DoS Hulk connections were joined into one flow, because the tool reuses source ports and NFStream does not end a flow at TCP FIN. Byte counts cover payload only. Payload content is not inspected.

### 3.3 Labels

The labels follow the corrected attack windows and addresses of Liu et al. [3]. Rules match in both directions, because NFStream sometimes takes the server as the source of a flow. Attack flows that carried no malicious payload are marked as "attempted" and count as benign. Engelen et al. made this choice in their benchmarks [2], and the documentation of the corrected datasets advises it in case of doubt.

The next table compares the number of flows per attack with the counts published by the authors, who used a corrected CICFlowMeter.

<!-- table:label_check -->
| attack | authors (fixed CICFlowMeter) | ours (NFStream) |
| --- | --- | --- |
| botnet | 736 | 736 |
| ddos | 95,144 | 93,178 |
| dos goldeneye | 7,567 | 7,916 |
| dos hulk | 158,468 | 158,026 |
| dos slowhttptest | 1,740 | 2,670 |
| dos slowloris | 3,859 | 5,052 |
| ftp-patator | 3,972 | 3,991 |
| heartbleed | 11 | 1 |
| infiltration | 36 | 16 |
| infiltration - portscan | 71,767 | 66,528 |
| portscan | 159,066 | 160,196 |
| ssh-patator | 2,961 | 2,961 |
| web attack - brute force | 73 | 73 |
| web attack - sql injection | 13 | 13 |
| web attack - xss | 18 | 18 |
<!-- /table -->

5 of 15 attack types match the published count exactly. DoS Hulk has 158,026 flows against 158,468. Slow DoS attacks are split into more flows, because NFStream ends a flow after 60 quiet seconds. Heartbleed, Infiltration and Slowhttptest differ most in relative terms.

### 3.4 Features and duplicates

Models see protocol, durations, packet and byte counts, packet sizes, inter-arrival times and TCP flag counts, for both directions together and for each one. Addresses, ports and timestamps are never features. Flows that agree on all features and on the attack family are reduced to one before splitting. The `original_random` baseline is the exception to all of this: it uses the published files as they are, including the destination port.

## 4. Method

### 4.1 Evaluation schemes

| Scheme | Training data | Test data | Question |
|---|---|---|---|
| `original_random` | published CIC-IDS2017 CSV files, every feature, duplicates kept | random part of the same files | What does the flattering setup give? |
| `corrected_random` | rebuilt and deduplicated flows | random part of the same dataset | What remains with rebuilt, relabelled and deduplicated data? |
| `temporal` | early days | later days | Are attacks from later days found? |
| `leave_one_family_out` | all families except one | the hidden family and benign flows | Is an unseen family found? |
| `cross_dataset` | 2017 or 2018 | the other one, shared families | Does the model transfer to another network? |
| `lab` | public datasets | own recording, shared families | Does it work on fresh traffic? |

Two points matter for reading the results. In both datasets the later days contain only attack families that are absent from the earlier days. The temporal scheme therefore measures new attacks, not drift of known ones. In the leave-one-family-out scheme, all flows of the hidden attack tool are removed from training, including attempted ones. Otherwise the model would have seen the tool under a benign label.

The first two schemes differ in features, labels, flow construction and duplicates at once. Their difference cannot be credited to one of these causes.

### 4.2 Models

We use a decision tree, a random forest, XGBoost, an Isolation Forest and a small multilayer perceptron. Each has two hyperparameter candidates, and validation data decide between them. Each fit uses about 50,000 training and 50,000 validation flows, and up to about 120,000 test flows (7,295 for the lab, 72,000 to 76,000 for four hidden-family tests in CSE-CIC-IDS2018). Small attack families are kept whole. All experiments except the language model pilot use five seeds. The symbol ± gives the standard deviation over seeds. It is not a confidence interval, and it does not describe variation between networks.

### 4.3 Metrics

The main metric is the detection rate at 0.1% false positives. If many flows share the score at the threshold, a fixed share of them is flagged, so that the budget is met. We report two versions:

- **Oracle:** the threshold is taken from the benign flows of the test set. This is how the number is usually given in papers. An operator cannot obtain it, because it needs labels for the traffic to be judged.
- **Deployed:** the threshold is taken from validation data and then left alone. We report the detection rate and the false-positive rate that really results.

We also report ROC AUC and two versions of macro-F1. Plain macro-F1 depends on the share of attacks in a test set. Balanced macro-F1 is computed as if attacks and benign flows were equally common, which makes the schemes comparable.

### 4.4 Language model comparison

A small pilot compares a local language model with the classical models. We run `qwen2.5:7b-instruct` through Ollama on a CPU. The model receives a few labelled examples and one flow as 14 values, and returns a score from 0 to 100. A decision tree and XGBoost are tested on the same flows in two versions: with the same 14 values and with all features. The trees are trained on the full training split, while the language model sees only the examples in its prompt. Half of the sampled flows are attacks. All models take their threshold from the same small calibration sample. The pilot uses one seed. We also record time and tokens per flow.

## 5. Results

### 5.1 From the flattering setup to unseen conditions

The table shows each model under each scheme.

<!-- table:headline -->
| trained on | scheme | decision_tree | isolation_forest | mlp | random_forest | xgboost |
| --- | --- | --- | --- | --- | --- | --- |
| cicids2017 | original_random | 0.510 ± 0.066 | 0.023 ± 0.015 | 0.870 ± 0.069 | 0.989 ± 0.004 | 0.994 ± 0.003 |
| cicids2017 | corrected_random | 0.814 ± 0.172 | 0.000 ± 0.000 | 0.990 ± 0.001 | 0.999 ± 0.000 | 0.999 ± 0.000 |
| cicids2017 | temporal | 0.014 ± 0.005 | 0.000 ± 0.000 | 0.934 ± 0.002 | 0.941 ± 0.001 | 0.944 ± 0.001 |
| cicids2017 | leave_one_family_out | 0.182 ± 0.038 | 0.000 ± 0.000 | 0.174 ± 0.002 | 0.315 ± 0.074 | 0.299 ± 0.049 |
| cicids2017 | cross_dataset | 0.008 ± 0.010 | 0.002 ± 0.001 | 0.005 ± 0.004 | 0.021 ± 0.005 | 0.034 ± 0.034 |
| cicids2017 | lab | 0.007 ± 0.010 | 0.000 ± 0.000 | 0.003 ± 0.000 | 0.019 ± 0.007 | 0.004 ± 0.000 |
| cicids2017+csecicids2018 | lab | 0.015 ± 0.006 | 0.000 ± 0.000 | 0.014 ± 0.008 | 0.027 ± 0.005 | 0.007 ± 0.003 |
| csecicids2018 | corrected_random | 0.465 ± 0.075 | 0.018 ± 0.004 | 0.931 ± 0.024 | 0.999 ± 0.000 | 0.999 ± 0.000 |
| csecicids2018 | temporal | 0.001 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.551 ± 0.370 | 0.026 ± 0.057 |
| csecicids2018 | leave_one_family_out | 0.084 ± 0.018 | 0.018 ± 0.011 | 0.011 ± 0.021 | 0.134 ± 0.042 | 0.159 ± 0.005 |
| csecicids2018 | cross_dataset | 0.005 ± 0.001 | 0.000 ± 0.000 | 0.002 ± 0.001 | 0.022 ± 0.001 | 0.031 ± 0.013 |
| csecicids2018 | lab | 0.004 ± 0.007 | 0.000 ± 0.000 | 0.010 ± 0.001 | 0.004 ± 0.003 | 0.002 ± 0.001 |
<!-- /table -->

XGBoost trained on CIC-IDS2017 finds 99.9% of attacks at 0.1% false positives on a random split. That falls to 29.9% on average when one attack family is hidden from training, 3.4% on the other public dataset and 0.4% on our own lab traffic. It stays at 94.4% on later days of the same dataset, whose new attacks are mostly DDoS. The same test on CSE-CIC-IDS2018, where the later attacks are also mostly DDoS, gives only 2.6%. Correcting the data did not lower the random-split score (99.4% with the published files, 99.9% after correction). The two setups differ in features, labels, flow construction and duplicates at once, so the small difference has no single cause. The tree ensembles score higher than the neural network in all three random splits.

### 5.2 Later days with new attacks

The table shows the results for later capture days, separately for each dataset.

<!-- table:temporal -->
| arrangement | model | tpr_oracle | tpr_deployed | fpr_deployed | auc | balanced_f1 | macro_f1 | attack_recall |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cicids2017 | decision_tree | 0.014 ± 0.005 | 0.016 ± 0.004 | 0.002 ± 0.001 | 0.129 ± 0.012 | 0.350 ± 0.004 | 0.432 ± 0.004 | 0.010 ± 0.002 |
| cicids2017 | isolation_forest | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.944 ± 0.004 | 0.904 ± 0.002 | 0.867 ± 0.003 | 0.610 ± 0.002 |
| cicids2017 | mlp | 0.934 ± 0.002 | 0.934 ± 0.002 | 0.001 ± 0.001 | 0.976 ± 0.003 | 0.966 ± 0.001 | 0.976 ± 0.001 | 0.259 ± 0.001 |
| cicids2017 | random_forest | 0.941 ± 0.001 | 0.941 ± 0.001 | 0.001 ± 0.000 | 0.988 ± 0.003 | 0.969 ± 0.000 | 0.978 ± 0.000 | 0.263 ± 0.002 |
| cicids2017 | xgboost | 0.944 ± 0.001 | 0.944 ± 0.001 | 0.001 ± 0.000 | 0.989 ± 0.004 | 0.970 ± 0.001 | 0.978 ± 0.000 | 0.270 ± 0.005 |
| csecicids2018 | decision_tree | 0.001 ± 0.000 | 0.001 ± 0.001 | 0.002 ± 0.001 | 0.500 ± 0.001 | 0.334 ± 0.001 | 0.324 ± 0.001 | 0.034 ± 0.018 |
| csecicids2018 | isolation_forest | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.002 ± 0.001 | 0.563 ± 0.032 | 0.345 ± 0.006 | 0.335 ± 0.006 | 0.448 ± 0.054 |
| csecicids2018 | mlp | 0.001 ± 0.000 | 0.001 ± 0.000 | 0.001 ± 0.001 | 0.735 ± 0.016 | 0.334 ± 0.000 | 0.323 ± 0.000 | 0.039 ± 0.003 |
| csecicids2018 | random_forest | 0.551 ± 0.370 | 0.931 ± 0.001 | 0.004 ± 0.001 | 0.989 ± 0.002 | 0.520 ± 0.255 | 0.511 ± 0.258 | 0.069 ± 0.094 |
| csecicids2018 | xgboost | 0.026 ± 0.057 | 0.320 ± 0.407 | 0.003 ± 0.001 | 0.992 ± 0.002 | 0.334 ± 0.001 | 0.324 ± 0.001 | 0.025 ± 0.019 |
<!-- /table -->

XGBoost keeps 94.4% on the later days of 2017. On the later days of 2018 it finds 2.6% on average, with a large spread between seeds, and the random forest 55.1%. Both later periods are mostly DDoS, with DoS in training, so similarity between attacks does not explain the difference. The 2018 result is very sensitive to the threshold: with the threshold carried over from validation data, the random forest finds 93.1% at 0.39% false positives and XGBoost 32.0% at 0.26%.

### 5.3 Unseen attack families

The table shows the results for each hidden attack family.

<!-- table:leave_one_family_out -->
| arrangement | model | tpr_oracle | tpr_deployed | fpr_deployed | auc | balanced_f1 | macro_f1 | attack_recall |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cicids2017, botnet unseen | decision_tree | 0.013 ± 0.028 | 0.015 ± 0.034 | 0.001 ± 0.000 | 0.512 ± 0.020 | 0.349 ± 0.035 | 0.508 ± 0.021 | 0.015 ± 0.034 |
| cicids2017, botnet unseen | isolation_forest | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.393 ± 0.129 | 0.371 ± 0.002 | 0.465 ± 0.003 | 0.074 ± 0.001 |
| cicids2017, botnet unseen | mlp | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.949 ± 0.019 | 0.333 ± 0.000 | 0.498 ± 0.000 | 0.000 ± 0.000 |
| cicids2017, botnet unseen | random_forest | 0.104 ± 0.128 | 0.190 ± 0.254 | 0.001 ± 0.000 | 0.989 ± 0.007 | 0.384 ± 0.070 | 0.537 ± 0.053 | 0.051 ± 0.071 |
| cicids2017, botnet unseen | xgboost | 0.007 ± 0.010 | 0.007 ± 0.010 | 0.001 ± 0.000 | 0.987 ± 0.002 | 0.333 ± 0.000 | 0.499 ± 0.000 | 0.000 ± 0.000 |
| cicids2017, brute_force unseen | decision_tree | 0.083 ± 0.185 | 0.078 ± 0.174 | 0.001 ± 0.000 | 0.453 ± 0.277 | 0.416 ± 0.186 | 0.554 ± 0.149 | 0.106 ± 0.237 |
| cicids2017, brute_force unseen | isolation_forest | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.809 ± 0.020 | 0.468 ± 0.224 | 0.509 ± 0.074 | 0.229 ± 0.312 |
| cicids2017, brute_force unseen | mlp | 0.000 ± 0.001 | 0.000 ± 0.001 | 0.001 ± 0.000 | 0.930 ± 0.011 | 0.334 ± 0.000 | 0.489 ± 0.000 | 0.002 ± 0.000 |
| cicids2017, brute_force unseen | random_forest | 0.035 ± 0.075 | 0.025 ± 0.051 | 0.001 ± 0.000 | 0.783 ± 0.016 | 0.377 ± 0.059 | 0.527 ± 0.052 | 0.043 ± 0.058 |
| cicids2017, brute_force unseen | xgboost | 0.001 ± 0.001 | 0.001 ± 0.001 | 0.001 ± 0.000 | 0.852 ± 0.042 | 0.334 ± 0.001 | 0.489 ± 0.001 | 0.001 ± 0.001 |
| cicids2017, ddos unseen | decision_tree | 0.869 ± 0.079 | 0.833 ± 0.097 | 0.001 ± 0.000 | 0.998 ± 0.000 | 0.986 ± 0.019 | 0.988 ± 0.015 | 0.976 ± 0.037 |
| cicids2017, ddos unseen | isolation_forest | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.962 ± 0.006 | 0.927 ± 0.003 | 0.909 ± 0.005 | 0.996 ± 0.005 |
| cicids2017, ddos unseen | mlp | 0.992 ± 0.003 | 0.991 ± 0.003 | 0.001 ± 0.000 | 1.000 ± 0.000 | 0.997 ± 0.001 | 0.997 ± 0.001 | 0.998 ± 0.002 |
| cicids2017, ddos unseen | random_forest | 1.000 ± 0.000 | 1.000 ± 0.000 | 0.001 ± 0.000 | 1.000 ± 0.000 | 0.999 ± 0.000 | 0.999 ± 0.000 | 1.000 ± 0.000 |
| cicids2017, ddos unseen | xgboost | 0.999 ± 0.001 | 0.999 ± 0.001 | 0.001 ± 0.000 | 1.000 ± 0.000 | 0.999 ± 0.001 | 0.999 ± 0.001 | 0.999 ± 0.001 |
| cicids2017, dos unseen | decision_tree | 0.042 ± 0.068 | 0.042 ± 0.068 | 0.001 ± 0.000 | 0.345 ± 0.186 | 0.375 ± 0.066 | 0.362 ± 0.066 | 0.042 ± 0.068 |
| cicids2017, dos unseen | isolation_forest | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.940 ± 0.005 | 0.909 ± 0.011 | 0.911 ± 0.012 | 0.955 ± 0.037 |
| cicids2017, dos unseen | mlp | 0.011 ± 0.013 | 0.005 ± 0.005 | 0.001 ± 0.000 | 0.869 ± 0.022 | 0.389 ± 0.013 | 0.375 ± 0.013 | 0.054 ± 0.013 |
| cicids2017, dos unseen | random_forest | 0.601 ± 0.365 | 0.560 ± 0.349 | 0.001 ± 0.000 | 0.998 ± 0.001 | 0.601 ± 0.279 | 0.591 ± 0.284 | 0.363 ± 0.414 |
| cicids2017, dos unseen | xgboost | 0.583 ± 0.309 | 0.541 ± 0.343 | 0.001 ± 0.000 | 0.996 ± 0.003 | 0.723 ± 0.227 | 0.714 ± 0.231 | 0.524 ± 0.337 |
| cicids2017, port_scan unseen | decision_tree | 0.079 ± 0.030 | 0.080 ± 0.029 | 0.001 ± 0.000 | 0.589 ± 0.185 | 0.417 ± 0.029 | 0.566 ± 0.024 | 0.082 ± 0.030 |
| cicids2017, port_scan unseen | isolation_forest | 0.000 ± 0.000 | 0.003 ± 0.006 | 0.001 ± 0.000 | 0.787 ± 0.027 | 0.665 ± 0.003 | 0.498 ± 0.007 | 0.494 ± 0.008 |
| cicids2017, port_scan unseen | mlp | 0.040 ± 0.001 | 0.040 ± 0.002 | 0.001 ± 0.000 | 0.653 ± 0.033 | 0.379 ± 0.002 | 0.533 ± 0.002 | 0.043 ± 0.002 |
| cicids2017, port_scan unseen | random_forest | 0.147 ± 0.048 | 0.139 ± 0.053 | 0.001 ± 0.000 | 0.924 ± 0.031 | 0.393 ± 0.004 | 0.549 ± 0.003 | 0.056 ± 0.004 |
| cicids2017, port_scan unseen | xgboost | 0.200 ± 0.025 | 0.188 ± 0.030 | 0.001 ± 0.000 | 0.937 ± 0.021 | 0.448 ± 0.046 | 0.597 ± 0.039 | 0.115 ± 0.050 |
| cicids2017, web_attack unseen | decision_tree | 0.008 ± 0.004 | 0.008 ± 0.004 | 0.001 ± 0.000 | 0.502 ± 0.000 | 0.341 ± 0.005 | 0.501 ± 0.001 | 0.008 ± 0.004 |
| cicids2017, web_attack unseen | isolation_forest | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.908 ± 0.003 | 0.869 ± 0.004 | 0.468 ± 0.003 | 0.877 ± 0.004 |
| cicids2017, web_attack unseen | mlp | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.777 ± 0.101 | 0.333 ± 0.000 | 0.499 ± 0.000 | 0.000 ± 0.000 |
| cicids2017, web_attack unseen | random_forest | 0.006 ± 0.005 | 0.004 ± 0.005 | 0.001 ± 0.000 | 0.926 ± 0.046 | 0.339 ± 0.006 | 0.502 ± 0.003 | 0.006 ± 0.005 |
| cicids2017, web_attack unseen | xgboost | 0.004 ± 0.005 | 0.004 ± 0.005 | 0.001 ± 0.000 | 0.960 ± 0.015 | 0.333 ± 0.000 | 0.500 ± 0.000 | 0.000 ± 0.000 |
| csecicids2018, botnet unseen | decision_tree | 0.028 ± 0.055 | 0.023 ± 0.044 | 0.001 ± 0.000 | 0.546 ± 0.058 | 0.385 ± 0.097 | 0.532 ± 0.079 | 0.056 ± 0.106 |
| csecicids2018, botnet unseen | isolation_forest | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.731 ± 0.043 | 0.749 ± 0.038 | 0.415 ± 0.036 | 1.000 ± 0.000 |
| csecicids2018, botnet unseen | mlp | 0.066 ± 0.146 | 0.093 ± 0.203 | 0.001 ± 0.000 | 0.785 ± 0.001 | 0.885 ± 0.001 | 0.878 ± 0.006 | 0.783 ± 0.001 |
| csecicids2018, botnet unseen | random_forest | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.991 ± 0.002 | 0.333 ± 0.000 | 0.490 ± 0.000 | 0.000 ± 0.000 |
| csecicids2018, botnet unseen | xgboost | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.976 ± 0.017 | 0.333 ± 0.000 | 0.490 ± 0.000 | 0.000 ± 0.000 |
| csecicids2018, brute_force unseen | decision_tree | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.283 ± 0.377 | 0.332 ± 0.000 | 0.301 ± 0.000 | 0.000 ± 0.000 |
| csecicids2018, brute_force unseen | isolation_forest | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.864 ± 0.024 | 0.732 ± 0.079 | 0.752 ± 0.076 | 1.000 ± 0.000 |
| csecicids2018, brute_force unseen | mlp | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.862 ± 0.044 | 0.331 ± 0.000 | 0.300 ± 0.000 | 0.000 ± 0.000 |
| csecicids2018, brute_force unseen | random_forest | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.979 ± 0.005 | 0.333 ± 0.000 | 0.301 ± 0.000 | 0.000 ± 0.000 |
| csecicids2018, brute_force unseen | xgboost | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.981 ± 0.006 | 0.333 ± 0.000 | 0.301 ± 0.000 | 0.000 ± 0.000 |
| csecicids2018, ddos unseen | decision_tree | 0.443 ± 0.041 | 0.423 ± 0.083 | 0.001 ± 0.000 | 0.984 ± 0.021 | 0.978 ± 0.023 | 0.956 ± 0.049 | 0.960 ± 0.047 |
| csecicids2018, ddos unseen | isolation_forest | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.557 ± 0.066 | 0.314 ± 0.003 | 0.166 ± 0.002 | 0.009 ± 0.000 |
| csecicids2018, ddos unseen | mlp | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.985 ± 0.002 | 0.367 ± 0.030 | 0.209 ± 0.031 | 0.033 ± 0.029 |
| csecicids2018, ddos unseen | random_forest | 0.857 ± 0.293 | 0.869 ± 0.165 | 0.001 ± 0.000 | 0.999 ± 0.000 | 0.999 ± 0.001 | 0.999 ± 0.001 | 0.999 ± 0.001 |
| csecicids2018, ddos unseen | xgboost | 0.999 ± 0.001 | 0.999 ± 0.001 | 0.001 ± 0.000 | 1.000 ± 0.000 | 0.999 ± 0.000 | 0.999 ± 0.001 | 0.999 ± 0.001 |
| csecicids2018, dos unseen | decision_tree | 0.021 ± 0.015 | 0.021 ± 0.016 | 0.001 ± 0.000 | 0.549 ± 0.064 | 0.410 ± 0.046 | 0.386 ± 0.046 | 0.075 ± 0.046 |
| csecicids2018, dos unseen | isolation_forest | 0.107 ± 0.071 | 0.086 ± 0.069 | 0.001 ± 0.000 | 0.932 ± 0.003 | 0.737 ± 0.030 | 0.753 ± 0.029 | 1.000 ± 0.000 |
| csecicids2018, dos unseen | mlp | 0.005 ± 0.011 | 0.004 ± 0.009 | 0.001 ± 0.000 | 0.554 ± 0.218 | 0.373 ± 0.090 | 0.349 ± 0.091 | 0.044 ± 0.096 |
| csecicids2018, dos unseen | random_forest | 0.012 ± 0.001 | 0.017 ± 0.008 | 0.001 ± 0.000 | 0.990 ± 0.002 | 0.359 ± 0.012 | 0.335 ± 0.012 | 0.024 ± 0.011 |
| csecicids2018, dos unseen | xgboost | 0.030 ± 0.008 | 0.029 ± 0.006 | 0.001 ± 0.000 | 0.970 ± 0.007 | 0.372 ± 0.008 | 0.347 ± 0.008 | 0.036 ± 0.008 |
| csecicids2018, infiltration unseen | decision_tree | 0.007 ± 0.015 | 0.007 ± 0.015 | 0.001 ± 0.000 | 0.534 ± 0.039 | 0.349 ± 0.034 | 0.507 ± 0.019 | 0.016 ± 0.033 |
| csecicids2018, infiltration unseen | isolation_forest | 0.016 ± 0.006 | 0.016 ± 0.006 | 0.001 ± 0.000 | 0.763 ± 0.021 | 0.702 ± 0.018 | 0.352 ± 0.014 | 0.897 ± 0.005 |
| csecicids2018, infiltration unseen | mlp | 0.004 ± 0.000 | 0.004 ± 0.000 | 0.001 ± 0.000 | 0.656 ± 0.027 | 0.337 ± 0.002 | 0.499 ± 0.000 | 0.004 ± 0.002 |
| csecicids2018, infiltration unseen | random_forest | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.892 ± 0.008 | 0.333 ± 0.000 | 0.499 ± 0.000 | 0.000 ± 0.000 |
| csecicids2018, infiltration unseen | xgboost | 0.001 ± 0.002 | 0.001 ± 0.002 | 0.001 ± 0.000 | 0.851 ± 0.017 | 0.334 ± 0.002 | 0.499 ± 0.001 | 0.001 ± 0.002 |
| csecicids2018, port_scan unseen | decision_tree | 0.051 ± 0.035 | 0.067 ± 0.032 | 0.001 ± 0.000 | 0.547 ± 0.021 | 0.416 ± 0.026 | 0.558 ± 0.023 | 0.080 ± 0.026 |
| csecicids2018, port_scan unseen | isolation_forest | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.886 ± 0.008 | 0.751 ± 0.026 | 0.457 ± 0.025 | 0.978 ± 0.008 |
| csecicids2018, port_scan unseen | mlp | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.203 ± 0.024 | 0.352 ± 0.001 | 0.500 ± 0.001 | 0.018 ± 0.001 |
| csecicids2018, port_scan unseen | random_forest | 0.070 ± 0.011 | 0.090 ± 0.021 | 0.001 ± 0.000 | 0.804 ± 0.026 | 0.366 ± 0.015 | 0.515 ± 0.013 | 0.030 ± 0.014 |
| csecicids2018, port_scan unseen | xgboost | 0.041 ± 0.011 | 0.038 ± 0.012 | 0.001 ± 0.000 | 0.810 ± 0.012 | 0.358 ± 0.011 | 0.508 ± 0.010 | 0.023 ± 0.010 |
| csecicids2018, web_attack unseen | decision_tree | 0.039 ± 0.033 | 0.035 ± 0.029 | 0.001 ± 0.000 | 0.324 ± 0.305 | 0.391 ± 0.042 | 0.528 ± 0.023 | 0.056 ± 0.041 |
| csecicids2018, web_attack unseen | isolation_forest | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.960 ± 0.002 | 0.755 ± 0.027 | 0.358 ± 0.020 | 1.000 ± 0.000 |
| csecicids2018, web_attack unseen | mlp | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.803 ± 0.147 | 0.412 ± 0.024 | 0.520 ± 0.009 | 0.078 ± 0.024 |
| csecicids2018, web_attack unseen | random_forest | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.001 ± 0.000 | 0.993 ± 0.003 | 0.333 ± 0.000 | 0.499 ± 0.000 | 0.000 ± 0.000 |
| csecicids2018, web_attack unseen | xgboost | 0.041 ± 0.021 | 0.041 ± 0.021 | 0.001 ± 0.000 | 0.977 ± 0.009 | 0.384 ± 0.013 | 0.535 ± 0.011 | 0.048 ± 0.013 |
<!-- /table -->

At 0.1% false positives, XGBoost finds under 5% of the attacks in 9 of 13 hidden-family tests. It does better on DDoS in CSE-CIC-IDS2018 (99.9%), DDoS in CIC-IDS2017 (99.9%), DoS in CIC-IDS2017 (58.3%), port scan in CIC-IDS2017 (20.0%). DoS and DDoS are related, and hiding one leaves the other in training. This may help, but it is not a full explanation: DoS in CSE-CIC-IDS2018 is found only 3.0% of the time although DDoS stays in training, and the DoS result in CIC-IDS2017 varies widely between seeds (± 30.9 points).

### 5.4 Transfer between datasets

The table shows both transfer directions between the two public datasets.

<!-- table:cross_dataset -->
| arrangement | model | tpr_oracle | tpr_deployed | fpr_deployed | auc | balanced_f1 | macro_f1 | attack_recall |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cicids2017 → csecicids2018 | decision_tree | 0.008 ± 0.010 | 0.087 ± 0.091 | 0.028 ± 0.025 | 0.561 ± 0.063 | 0.466 ± 0.105 | 0.436 ± 0.106 | 0.374 ± 0.078 |
| cicids2017 → csecicids2018 | isolation_forest | 0.002 ± 0.001 | 0.053 ± 0.030 | 0.006 ± 0.001 | 0.498 ± 0.028 | 0.562 ± 0.002 | 0.573 ± 0.002 | 0.750 ± 0.030 |
| cicids2017 → csecicids2018 | mlp | 0.005 ± 0.004 | 0.021 ± 0.005 | 0.013 ± 0.008 | 0.744 ± 0.091 | 0.367 ± 0.024 | 0.335 ± 0.024 | 0.149 ± 0.030 |
| cicids2017 → csecicids2018 | random_forest | 0.021 ± 0.005 | 0.042 ± 0.001 | 0.030 ± 0.016 | 0.694 ± 0.066 | 0.373 ± 0.001 | 0.340 ± 0.001 | 0.311 ± 0.005 |
| cicids2017 → csecicids2018 | xgboost | 0.034 ± 0.034 | 0.235 ± 0.008 | 0.015 ± 0.005 | 0.863 ± 0.025 | 0.539 ± 0.011 | 0.508 ± 0.011 | 0.447 ± 0.012 |
| csecicids2018 → cicids2017 | decision_tree | 0.005 ± 0.001 | 0.470 ± 0.119 | 0.096 ± 0.025 | 0.865 ± 0.033 | 0.856 ± 0.022 | 0.818 ± 0.020 | 0.628 ± 0.086 |
| csecicids2018 → cicids2017 | isolation_forest | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.002 ± 0.001 | 0.798 ± 0.019 | 0.403 ± 0.025 | 0.293 ± 0.025 | 1.000 ± 0.000 |
| csecicids2018 → cicids2017 | mlp | 0.002 ± 0.001 | 0.020 ± 0.017 | 0.004 ± 0.002 | 0.624 ± 0.047 | 0.524 ± 0.056 | 0.585 ± 0.050 | 0.379 ± 0.040 |
| csecicids2018 → cicids2017 | random_forest | 0.022 ± 0.001 | 0.113 ± 0.098 | 0.010 ± 0.010 | 0.923 ± 0.005 | 0.593 ± 0.154 | 0.641 ± 0.124 | 0.375 ± 0.123 |
| csecicids2018 → cicids2017 | xgboost | 0.031 ± 0.013 | 0.265 ± 0.181 | 0.029 ± 0.014 | 0.925 ± 0.027 | 0.600 ± 0.190 | 0.651 ± 0.161 | 0.462 ± 0.097 |
<!-- /table -->

At 0.1% false positives, the best average result across datasets is 3.4% (XGBoost, trained on CIC-IDS2017, ± 3.4 points between seeds). ROC AUC across datasets stays at 0.86 and 0.93 for XGBoost, 0.69 and 0.92 for the random forest, and 0.74 and 0.62 for the neural network (trained on 2017 and on 2018). For these three models the ranking keeps some signal, but not where an analyst would need it, at very few false alarms. Trained on 2017, the decision tree (0.56) and the Isolation Forest (0.50) are close to chance. With a threshold carried over from validation data, the false-positive rate in the other dataset was 0.2% to 9.6% instead of the planned 0.1%. The worst case was the decision tree trained on CSE-CIC-IDS2018: 9.6%, 96 times the plan, while it found 47.0% of the attacks.

### 5.5 Own lab

The table shows models trained on public data and tested on the lab recording.

<!-- table:lab -->
| arrangement | model | tpr_oracle | tpr_deployed | fpr_deployed | auc | balanced_f1 | macro_f1 | attack_recall |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cicids2017 → lab | decision_tree | 0.007 ± 0.010 | 0.021 ± 0.002 | 0.013 ± 0.010 | 0.527 ± 0.048 | 0.396 ± 0.090 | 0.333 ± 0.093 | 0.434 ± 0.125 |
| cicids2017 → lab | isolation_forest | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.004 ± 0.002 | 0.294 ± 0.017 | 0.286 ± 0.006 | 0.235 ± 0.006 | 0.162 ± 0.006 |
| cicids2017 → lab | mlp | 0.003 ± 0.000 | 0.004 ± 0.001 | 0.014 ± 0.003 | 0.750 ± 0.101 | 0.347 ± 0.007 | 0.283 ± 0.007 | 0.258 ± 0.044 |
| cicids2017 → lab | random_forest | 0.019 ± 0.007 | 0.023 ± 0.000 | 0.006 ± 0.005 | 0.910 ± 0.022 | 0.353 ± 0.007 | 0.288 ± 0.007 | 0.339 ± 0.035 |
| cicids2017 → lab | xgboost | 0.004 ± 0.000 | 0.029 ± 0.024 | 0.010 ± 0.006 | 0.787 ± 0.075 | 0.342 ± 0.007 | 0.277 ± 0.007 | 0.198 ± 0.031 |
| cicids2017+csecicids2018 → lab | decision_tree | 0.015 ± 0.006 | 0.007 ± 0.003 | 0.000 ± 0.001 | 0.623 ± 0.145 | 0.445 ± 0.190 | 0.387 ± 0.205 | 0.352 ± 0.137 |
| cicids2017+csecicids2018 → lab | isolation_forest | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.246 ± 0.046 | 0.219 ± 0.030 | 0.185 ± 0.025 | 0.284 ± 0.048 |
| cicids2017+csecicids2018 → lab | mlp | 0.014 ± 0.008 | 0.004 ± 0.001 | 0.000 ± 0.000 | 0.746 ± 0.011 | 0.363 ± 0.010 | 0.298 ± 0.010 | 0.325 ± 0.017 |
| cicids2017+csecicids2018 → lab | random_forest | 0.027 ± 0.005 | 0.008 ± 0.002 | 0.000 ± 0.000 | 0.914 ± 0.015 | 0.345 ± 0.003 | 0.280 ± 0.003 | 0.324 ± 0.018 |
| cicids2017+csecicids2018 → lab | xgboost | 0.007 ± 0.003 | 0.010 ± 0.004 | 0.006 ± 0.006 | 0.723 ± 0.114 | 0.342 ± 0.003 | 0.277 ± 0.003 | 0.313 ± 0.030 |
| csecicids2018 → lab | decision_tree | 0.004 ± 0.007 | 0.005 ± 0.006 | 0.013 ± 0.013 | 0.489 ± 0.012 | 0.352 ± 0.027 | 0.289 ± 0.028 | 0.173 ± 0.089 |
| csecicids2018 → lab | isolation_forest | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.000 ± 0.000 | 0.506 ± 0.049 | 0.422 ± 0.167 | 0.403 ± 0.199 | 0.385 ± 0.283 |
| csecicids2018 → lab | mlp | 0.010 ± 0.001 | 0.011 ± 0.001 | 0.006 ± 0.003 | 0.726 ± 0.040 | 0.354 ± 0.020 | 0.291 ± 0.021 | 0.118 ± 0.007 |
| csecicids2018 → lab | random_forest | 0.004 ± 0.003 | 0.002 ± 0.002 | 0.000 ± 0.000 | 0.768 ± 0.051 | 0.336 ± 0.002 | 0.270 ± 0.002 | 0.077 ± 0.013 |
| csecicids2018 → lab | xgboost | 0.002 ± 0.001 | 0.002 ± 0.001 | 0.000 ± 0.000 | 0.339 ± 0.075 | 0.335 ± 0.001 | 0.270 ± 0.001 | 0.093 ± 0.005 |
<!-- /table -->

On average over seeds, no model finds more than 2.7% of the lab attacks at 0.1% false positives. About 99% of these attack flows are HTTP floods, Slowloris or web probes. Only 21 port scan and 29 password guessing flows remain after deduplication, so the number says little about those two. The random forest still ranks lab attacks well above benign flows overall (ROC AUC up to 0.91), but not at so few false alarms. The lab is small and scripted, so this does not show how the models would do in a company.

### 5.6 Language model pilot

The table shows detection quality and cost per flow on one shared sample for each split.

<!-- table:llm_comparison -->
| split | model | ROC AUC | balanced F1 | attacks detected (95% CI) | false alarms (95% CI) | seconds per flow | tokens per flow | flows | unparsable |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| cross_dataset:cicids2017->csecicids2018 | xgboost (all features) | 0.933 | 0.805 | 0.71 (0.53-0.85) | 0.10 (0.03-0.26) | 0.00069 | 0 | 58 | 0 |
| cross_dataset:cicids2017->csecicids2018 | xgboost (same 14 values) | 0.846 | 0.728 | 0.57 (0.39-0.73) | 0.10 (0.03-0.26) | 0.00022 | 0 | 58 | 0 |
| cross_dataset:cicids2017->csecicids2018 | decision_tree (all features) | 0.604 | 0.608 | 0.39 (0.24-0.58) | 0.13 (0.05-0.30) | 0.0001 | 0 | 58 | 0 |
| cross_dataset:cicids2017->csecicids2018 | decision_tree (same 14 values) | 0.718 | 0.708 | 0.54 (0.36-0.70) | 0.10 (0.03-0.26) | 0.0001 | 0 | 58 | 0 |
| cross_dataset:cicids2017->csecicids2018 | qwen2.5:7b-instruct | 0.651 | 0.666 | 0.46 (0.30-0.64) | 0.10 (0.03-0.26) | 5.3 | 886 | 58 | 0 |
| cross_dataset:csecicids2018->cicids2017 | xgboost (all features) | 0.994 | 0.965 | 0.96 (0.82-0.99) | 0.03 (0.01-0.17) | 0.0013 | 0 | 58 | 0 |
| cross_dataset:csecicids2018->cicids2017 | xgboost (same 14 values) | 0.995 | 0.916 | 1.00 (0.88-1.00) | 0.17 (0.07-0.34) | 0.00022 | 0 | 58 | 0 |
| cross_dataset:csecicids2018->cicids2017 | decision_tree (all features) | 0.724 | 0.732 | 0.61 (0.42-0.76) | 0.13 (0.05-0.30) | 0.00011 | 0 | 58 | 0 |
| cross_dataset:csecicids2018->cicids2017 | decision_tree (same 14 values) | 0.841 | 0.873 | 0.75 (0.57-0.87) | 0.00 (0.00-0.11) | 0.00017 | 0 | 58 | 0 |
| cross_dataset:csecicids2018->cicids2017 | qwen2.5:7b-instruct | 0.713 | 0.744 | 0.57 (0.39-0.73) | 0.07 (0.02-0.21) | 5.3 | 871 | 58 | 0 |
<!-- /table -->

With examples from CIC-IDS2017 and tests on CSE-CIC-IDS2018, its ROC AUC was 0.65, against 0.846 for XGBoost on the same 14 values. With examples from CSE-CIC-IDS2018 and tests on CIC-IDS2017, its ROC AUC was 0.71, against 0.995 for XGBoost on the same 14 values. The language model ranked flows better in 1 of 8 comparisons with trees (decision_tree (all features)). It needed about 5 seconds and 878 tokens per flow on a laptop CPU that was also doing other work. XGBoost was roughly 20,000 times faster. This is one model, one prompt, one seed and 58 test flows per split, half of them attacks, so it is an indication and not comparable with the main tables.

## 6. Limitations

- **Flow boundaries.** NFStream does not end flows at TCP FIN. In the 2018 DoS Hulk traffic, connections are still merged. Slow attacks can be split at pauses, so our counts differ from those of a corrected CICFlowMeter.
- **Tool behaviour.** Engelen et al. argue that the DoS Hulk traffic in CIC-IDS2017 does not work as the attack was intended [2]. Detecting it shows that a model recognises this tool, not an effective attack.
- **Near-duplicates.** Only exact duplicates are removed. Similar flows from one attack run can still fall on both sides of a random split.
- **Host effect in 2018.** All attacks come from captures of attacked hosts, while most benign flows come from other machines. A model may partly learn the host.
- **Capture effect.** Packet sizes depend on segmentation offload at each capture point. This can separate datasets for reasons unrelated to attacks.
- **Coverage.** Both public datasets are synthetic and come from related projects. The 2018 selection is partial. Transfer between them does not represent transfer to a company network.
- **Lab.** The lab is one short scripted recording with one operating system. It is a smoke test, not field data.
- **Language model.** The pilot uses one small model, one prompt and a small sample. It says nothing about larger or fine-tuned models.
- **Statistics.** Five seeds measure variation from sampling and training only.

## 7. Ethics

The public datasets were recorded in test environments and released for research. We keep only packet headers and the first payload bytes that fit into 128 bytes, and we do not inspect payload. All lab attacks run inside namespaces without an uplink or a default route, against services that we started for this purpose. The lab contains no real users and no real credentials. Weak spots that we report concern public datasets and generic models, not a deployed product.

## 8. Reproducibility

One configuration file sets the timeouts, seeds, split sizes and model candidates. Labelling rules are separate YAML files. Dependencies are pinned in a lock file. Downloads are verified by hash or CRC. The command line covers each step: `nids extract`, `nids label`, `nids run`, `nids compare-llm` and `nids report`. Tables and figures are generated from the stored raw results and are not typed by hand. Design decisions, with the evidence behind them, are recorded in `docs/adr/`.

## References

[1] I. Sharafaldin, A. Habibi Lashkari and A. A. Ghorbani. "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization." ICISSP 2018, pp. 108-116. doi:10.5220/0006639801080116

[2] G. Engelen, V. Rimmer and W. Joosen. "Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study." WTMC 2021, in IEEE Security and Privacy Workshops, pp. 7-12. doi:10.1109/SPW53761.2021.00009

[3] L. Liu, G. Engelen, T. Lynar, D. Essam and W. Joosen. "Error Prevalence in NIDS datasets: A Case Study on CIC-IDS-2017 and CSE-CIC-IDS-2018." IEEE Conference on Communications and Network Security (CNS) 2022, pp. 254-262. doi:10.1109/CNS56114.2022.9947235. Documentation: https://intrusion-detection.distrinet-research.be/CNS2022/

[4] A. Rosay, F. Carlier, E. Cheval and P. Leroux. "From CIC-IDS2017 to LYCOS-IDS2017: A corrected dataset for better performance." IEEE/WIC/ACM International Conference on Web Intelligence (WI-IAT) 2021, pp. 570-575. doi:10.1145/3486622.3493973

[5] M. Lanvin, P.-F. Gimenez, Y. Han, F. Majorczyk, L. Mé and É. Totel. "Errors in the CICIDS2017 Dataset and the Significant Differences in Detection Performances It Makes." Risks and Security of Internet and Systems (CRiSIS), LNCS, 2023, pp. 18-33. doi:10.1007/978-3-031-31108-6_2

[6] D. Pinto, J. Vitorino, E. Maia, I. Amorim and I. Praça. "Flow Exporter Impact on Intelligent Intrusion Detection Systems." arXiv:2412.14021, 2024.

[7] Z. Aouini and A. Pekar. "NFStream: A flexible network data analysis framework." Computer Networks 204, 108719, 2022. doi:10.1016/j.comnet.2021.108719

[8] M. Cantone, C. Marrocco and A. Bria. "Machine Learning in Network Intrusion Detection: A Cross-Dataset Generalization Study." IEEE Access 12, pp. 144489-144508, 2024. doi:10.1109/ACCESS.2024.3472907. Preprint under the title "On the Cross-Dataset Generalization of Machine Learning for Network Intrusion Detection": arXiv:2402.10974

[9] A. Zaro. "Adversarial Robustness Is Not Zero-Day Generalization: A Controlled Evaluation of Flow-Based Intrusion Detectors on Corrected CIC-IDS2017." arXiv:2611.00713, 2026.

[10] Communications Security Establishment and Canadian Institute for Cybersecurity. "A Realistic Cyber Defense Dataset (CSE-CIC-IDS2018)." Registry of Open Data on AWS. https://registry.opendata.aws/cse-cic-ids2018/ (accessed December 2026)
