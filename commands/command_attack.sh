# for IP in "${IP_LIST[@]}"; do
#     ssh ryosuke@$IP 'python3 -' < attack.py &
# done

# wait

# ssh attack list
PRIVATE_IP_LIST=(
    "192.168.100.101"
    # "192.168.100.102"
    # "192.168.100.103"
    # "192.168.100.104"
    # "192.168.100.105"
    # "192.168.100.106"
    # "192.168.100.107"
    # "192.168.100.108"
)

for IP in "${PRIVATE_IP_LIST[@]}"; do
    echo "Starting attack from $IP"
    ssh -i ~/.ssh/naist/id_rsa ryosuke@$IP 'sudo python3 -' < /home/ryosuke/Desktop/ddos_pop_testbed/codes/attack.py &
done

wait