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
