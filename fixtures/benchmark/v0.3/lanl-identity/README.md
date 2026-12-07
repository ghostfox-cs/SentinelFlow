# LANL Cyber1 identity case preparation

This draft prepares an authentication slice for the question “Did this account successfully log on from one host to another?” Real-data case selection and independent review are pending.

Use the `auth.txt.gz` archive from [LANL Cyber1](https://csr.lanl.gov/data/cyber1/). LANL publishes the source format and a copyright waiver on that page. Use a local copy of the archive. From the repository root, run the following command with the inclusive dataset-second bounds for the slice under review.

```shell
python scripts/slice_lanl_auth.py /path/to/auth.txt.gz lanl-auth.jsonl --start 1 --end 60
```

The command demonstrates the first minute of dataset time. The bounds are relative to the dataset epoch. For a candidate case, record the hash of the source archive, both bounds, the output hash, and the `source_line` values that support the conclusion. Each `source_line` identifies a one-based line in the decompressed archive. Missing values are emitted as JSON `null`.

Use the reported account, source host, destination host, logon type, orientation, and outcome to substantiate the observed authentication. A claim of credential misuse or lateral movement requires supporting evidence, such as a matching LANL red-team record. Missing or ambiguous identities and incomplete authentication coverage should be recorded as limitations of the case.
