# Evidence Triage

A read-only command-line toolkit for digital forensics coursework. It verifies
and copies existing flat images, inspects FAT16 root entries, extracts deleted
short entries with a contiguous free-cluster hypothesis, and carves PNG files
whose two fragments can occur in either physical order.

## Run

Use Python 3.10 or later. The tool and experiment use the standard library.
Run the controlled end-to-end experiment first:

~~~text
python run_experiment.py demo_run
python triage.py verify demo_run/inputs/fat16_deleted.img
python triage.py acquire demo_run/inputs/fat16_deleted.img working
python triage.py fat-list working/evidence.img
python triage.py fat-recover working/evidence.img 1 restored
python triage.py png-carve demo_run/inputs/png_reverse.img carved
~~~

Choose new output directories. Use --help on any subcommand for its options.
The experiment creates its own files and checks 13 CLI scenarios, including
failed hashes, a reused FAT entry, an overwritten file and a duplicate PNG tail.
Its experiment_results.json contains the comparison results and input hashes.

## Reading outputs

- **acquire** records source hashes before and after copying plus the copy hash.
- **fat-list** reports FAT16 parameters and root directory entries. Use
  --output to write an audit file as well as the JSON printed to the console.
- **fat-recover** checks that every assumed data cluster is free in every FAT,
  then exports exactly the directory size. Without a trusted --expect-file
  digest it reports unverified_candidate. The question mark represents the lost
  first byte of a deleted short filename.
- **png-carve** offers contiguous, forward and bidirectional modes. A result
  lists physical byte ranges in logical file order, with exclusive end offsets.
  Duplicate content across layouts does not identify a unique physical source.
- Analysis and acquisition audits record image SHA-256 values, operation, UTC
  times and the tool version. Results go to new directories.

## Scope

Inputs are regular files containing flat images. FAT16 inspection starts at
sector zero and covers root-directory short entries. Both file and partition
acquisition from physical devices are outside scope. FAT extraction assumes one
contiguous run. PNG validation supports non-interlaced 8-bit RGB with IHDR, IDAT
and IEND only, with a maximum decoded size of 16 MiB. PNG candidates have one or
two block-aligned fragments whose physical span fits the configured window.
The tool opens the input read-only. Real evidence acquisition and custody
require a separate procedure.
