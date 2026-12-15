"""Convert headerless UNSW-NB15 raw partitions to the benchmark input format."""
import argparse,csv
from pathlib import Path
p=argparse.ArgumentParser(description=__doc__);p.add_argument('source',type=Path);p.add_argument('output',type=Path);a=p.parse_args()
if a.source.resolve()==a.output.resolve():raise SystemExit('Input and output must differ')
with a.source.open(encoding='utf-8-sig',newline='') as source,a.output.open('x',encoding='utf-8',newline='') as dest:
    reader=csv.reader(source);writer=csv.writer(dest,lineterminator='\n');writer.writerow(['spkts','dpkts','dur','proto','attack_cat','label']);n=0
    for row in reader:
        if not row or row[0].strip().lower()=='srcip':continue
        if len(row)!=49:raise ValueError(f'Expected 49 columns at source row {reader.line_num}; got {len(row)}')
        if row[48].strip() not in ('0','1'):raise ValueError(f'Invalid label at source row {reader.line_num}')
        writer.writerow([row[i] for i in (16,17,6,4,47,48)]);n+=1
print(f'{n:,} records converted; compare SHA-256 with the original report before claiming exact reproducibility.')
