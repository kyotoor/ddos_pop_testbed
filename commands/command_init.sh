#! /bin/bash

rm -r results/amount_packets/
rm -r results/amount_flows/
rm -r results/figures/
rm -r output/cpu_usage/
rm -r output/flows/

uv run codes/config.py

wait