IP_LIST=(
    "163.221.52.201"
    "163.221.52.202"
    "163.221.52.203"
    "163.221.52.204"
    "163.221.52.205"
    "163.221.52.206"
    "163.221.52.207"
    "163.221.52.208"
    "163.221.52.209"
    "163.221.52.210"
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
    "192.168.100.109"
    "192.168.100.110"
)

for i in "${!IP_LIST[@]}";
do 
    IP="${IP_LIST[$i]}"
    PRIVATE_IP="${PRIVATE_IP_LIST[$i]}"
    
    echo "$IP"
    echo "$PRIVATE_IP"

    ssh -i ~/.ssh/id_rsa ryosuke@$IP "
        echo 'Setting up the target machine...'
        sudo apt update
        sudo apt upgrade -y
        sudo apt install hping3 -y
        
        echo 'Configuring the network...'
        sudo ip addr add ${PRIVATE_IP}/24 dev eth0
        sudo apt install python3-scapy
    "    
done

# Set private IP address for the target machine
# sudo ip addr add 192.168.100.111/24 dev eth0