def get_cpu_usage():
    cpu_list = []

    while running:
        cpu = psutil.cpu_percent(interval=None)
        cpu_list.append(cpu)
        
        time.sleep(0.1)

    return cpu_list

a = get_cpu_usage()