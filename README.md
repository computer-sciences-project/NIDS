# Advanced Hybrid NIDS / IPS Prototype

This project is separated module-wise to make testing and debugging easier.

## System requirment

Ncap is one of the network monitoring driver of the system.

## Install

```bash
pip install -r requirements.txt
```

On Windows, install Npcap and run the terminal as Administrator for packet sniffing.

## Run GUI

```bash
python main.py
```

## File Structure

```text
advanced_hybrid_nids/
│── main.py
│── requirements.txt
│── README.md
│
├── nids/
│   ├── __init__.py
│   ├── core.py
│   ├── signatures.py
│   ├── anomaly.py
│   ├── firewall.py
│   └── utils.py
│
└── gui/
    ├── __init__.py
    └── app.py
```
