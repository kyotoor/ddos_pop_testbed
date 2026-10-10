#! /bin/bash

rm -r results/amount_packets/
rm -r results/amount_flows/
rm -r results/figures/
rm -r output/cpu_usage/
rm -r results/cpu_usage/
rm -r results/flows/
rm -r output/queue/
rm -r output/cpu_usage/
rm -r results/queue/
rm -r results/prediction/

uv run codes/config.py

wait