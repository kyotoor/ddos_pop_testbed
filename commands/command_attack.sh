# for IP in "${IP_LIST[@]}"; do
#     ssh ryosuke@$IP 'python3 -' < attack.py &
# done

# wait

# ssh attack list
ssh -i ~/.ssh/naist/id_rsa ryosuke@192.168.100.101  'sudo python3 -' < /home/ryosuke/Desktop/ddos_pop_testbed/codes/attack.py