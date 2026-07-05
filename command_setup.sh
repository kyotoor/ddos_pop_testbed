IP_LIST=(
    "163.221.52.166"
    "163.221.52.132"
    "163.221.52.181"
    "163.221.52.140"
    "163.221.52.184"
    "163.221.52.145"
    "163.221.52.146"
    "163.221.52.141"
)

PRIVATE_IP_LIST=(
    "192.168.100.101"
    "192.168.100.102"
    "192.168.100.103"
    "192.168.100.104"
    "192.168.100.105"
    "192.168.100.106"
    "192.168.100.107"
    "192.168.100.108"
)

for i in "${!IP_LIST[@]}";
do 
    IP="${IP_LIST[$i]}"
    PRIVATE_IP="${PRIVATE_IP_LIST[$i]}"
    
    echo "$IP"
    echo "$PRIVATE_IP"

    ssh -i ~/.ssh/naist/id_rsa ryosuke@$IP "
        # sudo apt update
        # sudo apt upgrade -y
        # sudo apt install hping3 -y

        sudo ip addr add ${PRIVATE_IP}/24 dev eth0
        # sudo apt install python3-scapy
    "    
done

# Set private IP address for the target machine
sudo ip addr add 192.168.100.109/24 dev enp0s31f6