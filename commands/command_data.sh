wget -P data/original/ https://mawi.wide.ad.jp/mawi/samplepoint-F/2024/202411191400.pcap.gz
wget -P data/original/http://www.fukuda-lab.org/mawilab/v1.1/2024/11/19/20241119_anomalous_suspicious.csv
wget -P data/original/ http://www.fukuda-lab.org/mawilab/v1.1/2024/11/19/20241119_notice.csv
gunzip data/original/202411191400.pcap.gzgunzip 
rm data/original/202411191400.pcap.gz