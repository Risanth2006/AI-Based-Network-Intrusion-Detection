\# Independent Model Testing Report

\## AI Network Intrusion Detection System



\### 1. Project Overview

The AI Network Intrusion Detection System uses a Random Forest machine learning model to identify network traffic as BENIGN or DDoS.



\### 2. Testing Objective

The objective of this independent test is to evaluate how often the trained model incorrectly identifies legitimate BENIGN network traffic as DDoS.



\### 3. Model Information

\- Algorithm: Random Forest Classifier

\- Model file: `backend/intrusion\_model.pkl`

\- Number of input features: 78

\- Class 0: BENIGN

\- Class 1: DDoS



\### 4. Independent Test Dataset

\- Dataset: Wednesday-workingHours.pcap\_ISCX.csv

\- Source: CIC-IDS2017 dataset

\- Selected records: BENIGN traffic only

\- Total BENIGN records tested: 440,031



\### 5. Testing Results



| Metric | Result |

|---|---:|

| Total BENIGN records | 440,031 |

| Correctly predicted BENIGN | 439,793 |

| Incorrectly predicted DDoS | 238 |

| False Positive Rate | 0.0541% |

| Correct BENIGN classification rate | 99.9459% |



\### 6. Result Analysis

The model correctly classified 439,793 legitimate BENIGN records.



A total of 238 BENIGN records were incorrectly classified as DDoS.



The observed False Positive Rate was 0.0541% on this independent BENIGN dataset.



\### 7. Conclusion

The independent BENIGN testing produced a low false-positive rate. This indicates that the model performed well at identifying legitimate traffic in this particular test dataset.



However, this test evaluates only BENIGN traffic. It does not establish DDoS detection recall or overall real-world accuracy. Additional independent attack testing is required.



\### 8. Disclaimer

This project is developed for educational and research purposes. The results are based on the selected dataset and testing environment. They should not be interpreted as a guarantee of real-world network security performance.



\---

\*\*Project:\*\* AI Network Intrusion Detection System  

\*\*Testing Type:\*\* Independent BENIGN False-Positive Testing  

\*\*Algorithm:\*\* Random Forest Classifier


### 9. Independent Attack Testing

Dataset: Wednesday-workingHours.pcap_ISCX.csv

Total attack records tested: 252,672

| Prediction | Records |
|---|---:|
| Predicted as DDoS | 20 |
| Predicted as BENIGN | 252,652 |
| Total | 252,672 |

Predicted DDoS percentage: 0.0079%

### 10. Attack Testing Analysis

The dataset contains DoS Hulk, DoS GoldenEye, DoS Slowloris, DoS Slowhttptest and Heartbleed attack records.

The current model supports only BENIGN and DDoS classification.

This test does not measure DDoS detection accuracy because the dataset contains different attack categories.

### 11. Model Limitations

- Supports only BENIGN and DDoS classification.
- Does not separately identify other attack categories.
- Further independent DDoS-specific testing is required.

### 12. Future Improvements

- Implement multi-class attack detection.
- Train with diverse attack datasets.
- Perform additional independent testing.
- Improve model generalization.

### 13. Final Conclusion

The independent BENIGN test showed a False Positive Rate of 0.0541%.

The exploratory attack test showed that the current binary model does not reliably identify other attack categories.

The system is currently designed for BENIGN vs DDoS binary classification and requires further validation before real-world deployment.


### 14. Held-Out DDoS Detection Testing

**Dataset:** Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv

**Testing Method:** Held-out testing using records after the first 100,000 rows.

**Total Test Records:** 125,745

#### Performance Metrics

| Metric | Result |
|---|---:|
| Accuracy | 99.8807% |
| Precision | 99.8729% |
| Recall | 99.9027% |
| F1 Score | 99.8878% |

#### Confusion Matrix

| Actual / Predicted | BENIGN | DDoS |
|---|---:|---:|
| BENIGN | 58,827 | 85 |
| DDoS | 65 | 66,768 |

#### Result Analysis

The model correctly classified 58,827 BENIGN records and 66,768 DDoS records.

It incorrectly classified 85 BENIGN records as DDoS and 65 DDoS records as BENIGN.

The model achieved 99.8807% accuracy on this held-out portion of the dataset.

#### Testing Limitation

The training and testing records come from the same original Friday DDoS capture file. Therefore, this evaluation is a held-out split, not a fully independent evaluation using a separate network capture.

Further validation using a different DDoS capture or dataset is required before making real-world performance claims.


15. MONDAY CROSS-CAPTURE BENIGN VALIDATION

15.1 Dataset Details

Dataset: Monday-WorkingHours.pcap_ISCX.csv
Testing Type: Cross-Capture BENIGN Validation
Model: Random Forest Classifier

15.2 Validation Results

Total BENIGN Records: 529,918
Correctly Predicted BENIGN: 529,335
Incorrectly Predicted DDoS: 583

False Positive Rate: 0.11%
Correct BENIGN Classification Rate: 99.89%

15.3 Result Analysis

The trained model was evaluated using the Monday network traffic dataset, which represents a different capture from the training dataset.

Out of 529,918 BENIGN records, 529,335 were correctly classified as BENIGN, while 583 were incorrectly classified as DDoS.

The observed False Positive Rate was 0.11%.

15.4 Conclusion

The model demonstrated a low false positive rate during this cross-capture BENIGN validation.

However, this test contains only BENIGN records and does not measure DDoS detection recall or overall classification accuracy.

This result provides additional evidence of the model's ability to identify BENIGN traffic from a different network capture.