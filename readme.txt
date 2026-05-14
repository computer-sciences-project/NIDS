Feature 	    Signature-Based Detection	        Anomaly-Based Detection
Main Idea       Looks for known attack patterns	    Looks for unusual behavior
Works Like      Matching fingerprints	            Detecting abnormal activity
Detects 	    Known attacks	                    Unknown/new attacks
Accuracy	    Very accurate for known threats	    Can detect zero-day attacks
False Positives Low                                 Higher
Training Needed	No	                                Yes (normal behavior baseline)
Speed	        Fast	                            Slower
Example	Detect  SQL Injection pattern	            Detect sudden traffic spike


What Scapy Does

Scapy acts like a packet sniffer.

It listens to network packets:

Internet/WiFi
      ↓
Network Card
      ↓
Scapy Sniffing
      ↓
Your NIDS



From Where Data Comes
Real-Time Network Traffic

Your system captures:

TCP packets
UDP packets
ICMP packets
Payload data
Source IP
Destination IP
Ports
Packet rate

from:

Browser traffic
Ping packets
Local network traffic
WiFi traffic
Testing attacks