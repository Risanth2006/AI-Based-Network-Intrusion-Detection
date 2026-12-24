\# AI Network Intrusion Detection System



An AI-powered Network Intrusion Detection System using Machine Learning, Python, Flask, and Scapy.



\## Project Overview



This project detects and classifies network traffic into two categories:



\- BENIGN - Normal network traffic.

\- DDoS - Potential Distributed Denial of Service attacks.



\## Features



\- CSV Network Traffic Analysis

\- Machine Learning-based Prediction

\- Live Network Packet Capture

\- Live Network Flow Monitoring

\- BENIGN and DDoS Classification

\- Network Traffic Visualization

\- Alert History

\- Browser Notifications

\- Alert Sound

\- Downloadable Prediction Reports



\## Technologies Used



\### Frontend

\- HTML

\- CSS

\- JavaScript

\- Chart.js



\### Backend

\- Python

\- Flask

\- Scapy



\### Machine Learning

\- Random Forest Classifier

\- Scikit-learn

\- Pandas

\- NumPy

\- Joblib



\## Machine Learning Models



\### CSV Model

\- Algorithm: Random Forest

\- Input Features: 78

\- Model: backend/intrusion\_model.pkl



\### Live Detection Model

\- Algorithm: Random Forest

\- Input Features: 4

\- Model: backend/live\_intrusion\_model.pkl



\## Installation



1\. Clone the repository.



2\. Create a virtual environment:



python -m venv venv



3\. Activate the environment:



.\\venv\\Scripts\\Activate.ps1



4\. Install dependencies:



pip install -r requirements.txt



5\. Run the application:



python backend/app.py



6\. Open the browser:



http://127.0.0.1:5000



\## Model Evaluation



The CSV model was evaluated using 100,000 dataset records with a stratified train-test split.



Evaluation metrics:

\- Accuracy

\- Precision

\- Recall

\- F1-Score

\- Confusion Matrix



Note: Results from this dataset split do not guarantee real-world detection performance.



\## Project Purpose



To demonstrate how Machine Learning can be used for network traffic analysis and intrusion detection.



\## Disclaimer



This project is developed for educational and research purposes.

