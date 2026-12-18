package datasets

// CatalogItem is one ready-made import recipe shown in the panel.
type CatalogItem struct {
	Spec
	// Recommended marks the most actionable datasets for web and bug bounty work.
	Recommended bool `json:"recommended"`
	// Rows is the approximate source size, for the operator's choice.
	Rows string `json:"rows"`
}

// Catalog lists public HuggingFace security datasets with their field
// mappings (the same recipes as the AIRecon dataset installer). Licenses are
// as declared by each publisher; the operator chooses what to import, and
// nothing is downloaded until they do. Most of these are instruction-tuning
// sets, partly machine-generated: the agents treat them as hints to verify.
func Catalog() []CatalogItem {
	qa := func(q, a string) Fields { return Fields{Query: q, Answer: a} }
	return []CatalogItem{
		{Recommended: true, Rows: "varies", Spec: Spec{
			ID: "bug-bounty-pentest", Name: "Bug Bounty & Pentest Methodology", HFPath: "AYI-NEDJIMI/bug-bounty-pentest-en",
			Category: "bug-bounty", License: "mit",
			Description: "Bug bounty and pentest techniques with exploitation steps, payload examples, detection bypasses and remediation.",
			Fields: Fields{Query: "question", Answer: "answer", ExtraFields: []string{
				"technique_name", "exploitation_steps", "payload_examples", "detection_bypass", "remediation", "vulnerability_type", "description"}},
		}},
		{Recommended: true, Rows: "~3,000", Spec: Spec{
			ID: "airecon-web-vuln-patterns", Name: "AIRecon Web Vulnerability Patterns", HFPath: "pikpikcu/airecon-datasets", Config: "web-vuln-patterns",
			Category: "web", License: "mit",
			Description: "Detection indicators, payload patterns and confirmation steps for XSS, SQLi, SSTI, SSRF, LFI and RCE.",
			Fields:      qa("instruction", "response"),
		}},
		{Recommended: true, Rows: "~3,000", Spec: Spec{
			ID: "airecon-api-security", Name: "AIRecon API Security", HFPath: "pikpikcu/airecon-datasets", Config: "api-security",
			Category: "api", License: "mit",
			Description: "REST, GraphQL and gRPC testing: endpoint discovery, auth bypass, IDOR, injection and rate limits.",
			Fields:      qa("instruction", "response"),
		}},
		{Recommended: true, Rows: "~3,000", Spec: Spec{
			ID: "airecon-recon-playbook", Name: "AIRecon Recon Playbook", HFPath: "pikpikcu/airecon-datasets", Config: "recon-playbook",
			Category: "recon", License: "mit",
			Description: "Reconnaissance methodology: subdomains, port scanning, fingerprinting and tool selection.",
			Fields:      qa("instruction", "response"),
		}},
		{Rows: "~3,000", Spec: Spec{
			ID: "airecon-network-recon", Name: "AIRecon Network Recon", HFPath: "pikpikcu/airecon-datasets", Config: "network-recon",
			Category: "network", License: "mit",
			Description: "Network enumeration: nmap sequences, service fingerprinting, SMB, FTP and SSH.",
			Fields:      qa("instruction", "response"),
		}},
		{Recommended: true, Rows: "~10,000", Spec: Spec{
			ID: "sql-injection-qa", Name: "SQL Injection Q&A", HFPath: "Kaveny/sql-injection",
			Category: "web", License: "apache-2.0",
			Description: "Conversational SQL injection material: detection, boolean, time and union based techniques, WAF bypass.",
			Fields:      Fields{ConversationsField: "conversations"},
		}},
		{Rows: "varies", Spec: Spec{
			ID: "nuclei-templates", Name: "Nuclei Template Generation", HFPath: "OzLabs/ernest-nuclei-templates-v3",
			Category: "pentest", License: "mit",
			Description: "Prompts paired with nuclei templates, useful to write detection templates.",
			Fields:      qa("prompt", "completion"),
		}},
		{Rows: "~1,000", Spec: Spec{
			ID: "apt-privesc", Name: "APT-Style Privilege Escalation", HFPath: "darkknight25/APT_STYLE_Privilege_Escalation_Dataset",
			Category: "post-exploitation", License: "mit",
			Description: "Privilege escalation techniques paired with the commands, with tactics.",
			Fields:      Fields{Query: "description", Answer: "command", ExtraFields: []string{"tactics", "category"}},
		}},
		{Rows: "10K-100K", Spec: Spec{
			ID: "red-team-offensive", Name: "Offensive Red Team", HFPath: "WNT3D/Ultimate-Offensive-Red-Team",
			Category: "red-team", License: "mit",
			Description: "Offensive technique instructions (privilege escalation, lateral movement, evasion).",
			Fields:      Fields{Query: "instruction", Answer: "output", Context: "input"},
		}},
		{Rows: "~20,000", Spec: Spec{
			ID: "stackexchange-re", Name: "Reverse Engineering StackExchange", HFPath: "mlfoundations-dev/stackexchange_reverseengineering",
			Category: "reverse-engineering", License: "cc-by-sa-4.0",
			Description: "Reverse engineering questions and community answers. CC BY-SA: attribute StackExchange when you reuse answers.",
			Fields:      qa("instruction", "completion"),
		}},
		{Rows: "varies", Spec: Spec{
			ID: "cybersecurity-cve", Name: "CVE Instructions", HFPath: "Bouquets/Cybersecurity-LLM-CVE",
			Category: "vulnerability", License: "mit",
			Description: "CVE descriptions and classification. Prefer vuln_intel_lookup and vendor advisories for facts.",
			Fields:      Fields{Query: "instruction", Answer: "outputs", Context: "inputs"},
		}},
		{Rows: "varies", Spec: Spec{
			ID: "ctf-instruct", Name: "CTF Instruct", HFPath: "Luoberta/CTF-Instruct",
			Category: "ctf", License: "mit",
			Description: "CTF techniques: pwn, web, crypto, forensics and reversing.",
			Fields:      qa("instruction", "output"),
		}},
		{Rows: "~2,000", Spec: Spec{
			ID: "nvd-security-instructions", Name: "NVD Security Instructions", HFPath: "AnamayaVyas/nvd-security-instructions",
			Category: "vulnerability", License: "mit",
			Description: "NVD-derived vulnerability assessment instructions (Llama text format).",
			Fields:      Fields{TextField: "text"},
		}},
		{Rows: "~84,000", Spec: Spec{
			ID: "cybersecurity-fenrir", Name: "Cybersecurity Fenrir v2", HFPath: "AlicanKiraz0/Cybersecurity-Dataset-Fenrir-v2.0",
			Category: "general", License: "mit", MaxRows: 20000,
			Description: "General cybersecurity instruction set (large, broad; imported up to 20,000 rows by default).",
			Fields:      Fields{Query: "user", Answer: "assistant", Context: "system"},
		}},
		{Rows: "~53,000", Spec: Spec{
			ID: "cybersecurity-qa", Name: "Cybersecurity Instruction Tuning", HFPath: "Trendyol/Trendyol-Cybersecurity-Instruction-Tuning-Dataset",
			Category: "general", License: "apache-2.0", MaxRows: 20000,
			Description: "General cybersecurity instruction set (imported up to 20,000 rows by default).",
			Fields:      Fields{Query: "user", Answer: "assistant", Context: "system"},
		}},
		{Rows: "~322,000", Spec: Spec{
			ID: "pentest-agent-chatml", Name: "Pentest Agent (ChatML)", HFPath: "7h3-R3v3n4n7/pentest-agent-dataset-chatml",
			Category: "pentest", License: "apache-2.0", MaxRows: 20000,
			Description: "Large pentest agent transcripts (CVE, exploitation, red team); imported up to 20,000 rows by default.",
			Fields:      Fields{ConversationsField: "messages"},
		}},
	}
}

// CatalogSpec returns the catalog recipe with this id, or nil.
func CatalogSpec(id string) *Spec {
	for _, it := range Catalog() {
		if it.ID == id {
			s := it.Spec
			return &s
		}
	}
	return nil
}
