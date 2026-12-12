# Bug Fix Documentation

| # | Function | What goes wrong | Cause in the code | Fix | How I found it |
|---|---|---|---|---|---|
| 1 | parse_syslog_ts | Single-digit days with padded spaces fail to parse. | Used `split(" ")`, which creates empty fields. | Used `split()` to handle multiple spaces. | Created a test for a single-digit day. |
| 2 | is_private_ip | Public IP addresses beginning with `10` may be incorrectly identified as private. | Used `ip.startswith("10")` instead of checking the actual network range. | Checked the RFC1918 private IPv4 ranges. | Tested private and public IP addresses, including `100.64.0.1`. |
| 3 | defang | Only the first dot in a URL is replaced. | Used `.replace(".", "[.]", 1)`. | Removed the replacement limit to replace every dot. | Tested a URL containing multiple dots. |
| 4 | shannon_entropy | Entropy values are calculated using the wrong logarithm base. | Used `math.log10()` instead of `math.log2()`. | Changed to `math.log2()`. | Tested strings with known entropy values. |
| 5 | roundup | CVSS scores are rounded normally instead of following CVSS rounding rules. | Used Python's `round(x, 1)`. | Implemented CVSS one-decimal roundup. | Tested 4.02, 4.0, 7.51 and 4.000000001. |
| 6 | cvss_severity | A CVSS score of 9.0 is incorrectly classified as High. | Used an incorrect severity condition. | Classified scores from 9.0 to 10.0 as Critical. | Tested scores 8.9, 9.0 and 10.0. |