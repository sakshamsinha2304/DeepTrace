# MalConv model notice

`malconv_ember2018.h5` is the pretrained MalConv checkpoint distributed by the Elastic EMBER repository:

- Source: https://github.com/elastic/ember/blob/master/malconv/malconv.h5
- Model code and limitations: https://github.com/elastic/ember/blob/master/malconv/README.md
- SHA-256: `957fd697149066ee2926b18d7008997479952fe083e2b3f8e3fa4a35e84b6bd3`
- License: GNU Affero General Public License v3.0; see `AGPL-3.0.txt`.
- Papers: H. S. Anderson and P. Roth, “EMBER: An Open Dataset for Training Static PE Malware Machine Learning Models” (2018), https://arxiv.org/abs/1804.04637; E. Raff et al., “Malware Detection by Eating a Whole EXE” (2017), https://arxiv.org/abs/1710.09435.

This checkpoint is a research artifact trained on historical Windows PE data. It accepts the first 1 MiB of bytes, is not updated with current threat data, and does not replace antivirus software. Its output is shown separately from exact test-pattern matches and rule-based triage.
