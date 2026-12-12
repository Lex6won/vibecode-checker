import re

region = "ASIA-PACIFIC-1"
tag = "hf_small"
sku = "SK000123"
digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
TOKEN_RE = re.compile(r"hf_[A-Za-z]{34}")
PMAK_RE = re.compile(r"PMAK-[a-f0-9]{24}-[a-f0-9]{34}")
label = "glsa_project_default"
task_id = "ASIAN_FOOD_SURVEY_2026"
