//! abidiff - Compare Solidity ABIs for compatibility
//!
//! Detects breaking changes between contract ABI versions:
//! - Added/removed functions
//! - Changed function signatures
//! - Added/removed events
//! - Changed event signatures
//! - Added/removed errors

use clap::Parser;
use colored::*;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use thiserror::Error;

// ============================================================================
// CLI
// ============================================================================

#[derive(Parser)]
#[command(name = "abidiff")]
#[command(about = "🔍 Compare Solidity ABIs - detect breaking changes")]
#[command(version)]
struct Cli {
    /// First ABI (file path or contract address)
    old: String,

    /// Second ABI (file path or contract address)
    new: String,

    /// Output as JSON
    #[arg(long, short)]
    json: bool,

    /// Etherscan API key (or set ETHERSCAN_API_KEY)
    #[arg(long, env = "ETHERSCAN_API_KEY")]
    api_key: Option<String>,

    /// Chain for Etherscan API
    #[arg(long, default_value = "mainnet")]
    chain: String,

    /// Show verbose output (include unchanged items)
    #[arg(long, short)]
    verbose: bool,
}

// ============================================================================
// ABI Types
// ============================================================================

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AbiItem {
    #[serde(rename = "type")]
    pub item_type: String,

    #[serde(default)]
    pub name: String,

    #[serde(default)]
    pub inputs: Vec<AbiParam>,

    #[serde(default)]
    pub outputs: Vec<AbiParam>,

    #[serde(rename = "stateMutability")]
    #[serde(default)]
    pub state_mutability: Option<String>,

    #[serde(default)]
    pub anonymous: Option<bool>,

    #[serde(default)]
    pub indexed: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AbiParam {
    pub name: String,

    #[serde(rename = "type")]
    pub param_type: String,

    #[serde(default)]
    pub indexed: Option<bool>,

    #[serde(default)]
    pub components: Option<Vec<AbiParam>>,

    #[serde(rename = "internalType")]
    #[serde(default)]
    pub internal_type: Option<String>,
}

// ============================================================================
// Parsed ABI Components
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct Function {
    pub name: String,
    pub selector: String,
    pub signature: String,
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
    pub state_mutability: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Event {
    pub name: String,
    pub topic: String,
    pub signature: String,
    pub inputs: Vec<(String, bool)>, // (type, indexed)
}

#[derive(Debug, Clone, Serialize)]
pub struct Error {
    pub name: String,
    pub selector: String,
    pub signature: String,
    pub inputs: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ParsedAbi {
    pub functions: HashMap<String, Function>,
    pub events: HashMap<String, Event>,
    pub errors: HashMap<String, Error>,
}

// ============================================================================
// Diff Types
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub enum ChangeType {
    Added,
    Removed,
    Modified,
}

#[derive(Debug, Clone, Serialize)]
pub struct FunctionChange {
    pub change_type: ChangeType,
    pub name: String,
    pub old: Option<Function>,
    pub new: Option<Function>,
    pub details: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventChange {
    pub change_type: ChangeType,
    pub name: String,
    pub old: Option<Event>,
    pub new: Option<Event>,
    pub details: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ErrorChange {
    pub change_type: ChangeType,
    pub name: String,
    pub old: Option<Error>,
    pub new: Option<Error>,
    pub details: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AbiDiff {
    pub functions: Vec<FunctionChange>,
    pub events: Vec<EventChange>,
    pub errors: Vec<ErrorChange>,
    pub breaking: bool,
    pub summary: DiffSummary,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffSummary {
    pub functions_added: usize,
    pub functions_removed: usize,
    pub functions_modified: usize,
    pub events_added: usize,
    pub events_removed: usize,
    pub events_modified: usize,
    pub errors_added: usize,
    pub errors_removed: usize,
    pub errors_modified: usize,
}

// ============================================================================
// Errors
// ============================================================================

#[derive(Error, Debug)]
pub enum AbiDiffError {
    #[error("Failed to read file: {0}")]
    FileRead(#[from] std::io::Error),

    #[error("Failed to parse ABI: {0}")]
    Parse(#[from] serde_json::Error),

    #[error("Failed to fetch from Etherscan: {0}")]
    Etherscan(String),

    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),

    #[error("Missing API key for Etherscan lookup")]
    MissingApiKey,
}

// ============================================================================
// Signature & Selector Computation
// ============================================================================

fn compute_selector(signature: &str) -> String {
    let mut hasher = Keccak256::new();
    hasher.update(signature.as_bytes());
    let result = hasher.finalize();
    format!("0x{}", hex::encode(&result[..4]))
}

fn compute_topic(signature: &str) -> String {
    let mut hasher = Keccak256::new();
    hasher.update(signature.as_bytes());
    let result = hasher.finalize();
    format!("0x{}", hex::encode(result))
}

fn format_param_type(param: &AbiParam) -> String {
    if let Some(components) = &param.components {
        // Tuple type
        let inner: Vec<String> = components.iter().map(format_param_type).collect();
        let tuple_str = format!("({})", inner.join(","));
        
        // Handle array suffix
        if param.param_type.ends_with("[]") {
            format!("{}[]", tuple_str)
        } else if param.param_type.contains('[') {
            // Fixed size array
            let bracket = param.param_type.find('[').unwrap();
            format!("{}{}", tuple_str, &param.param_type[bracket..])
        } else {
            tuple_str
        }
    } else {
        param.param_type.clone()
    }
}

fn build_function_signature(name: &str, inputs: &[AbiParam]) -> String {
    let params: Vec<String> = inputs.iter().map(format_param_type).collect();
    format!("{}({})", name, params.join(","))
}

// ============================================================================
// ABI Parsing
// ============================================================================

fn parse_abi(abi_json: &[AbiItem]) -> ParsedAbi {
    let mut functions = HashMap::new();
    let mut events = HashMap::new();
    let mut errors = HashMap::new();

    for item in abi_json {
        match item.item_type.as_str() {
            "function" => {
                let signature = build_function_signature(&item.name, &item.inputs);
                let selector = compute_selector(&signature);
                let inputs: Vec<String> = item.inputs.iter().map(format_param_type).collect();
                let outputs: Vec<String> = item.outputs.iter().map(format_param_type).collect();

                let func = Function {
                    name: item.name.clone(),
                    selector: selector.clone(),
                    signature,
                    inputs,
                    outputs,
                    state_mutability: item.state_mutability.clone().unwrap_or_default(),
                };
                
                // Use selector as key to detect overloads
                functions.insert(selector, func);
            }
            "event" => {
                let signature = build_function_signature(&item.name, &item.inputs);
                let topic = compute_topic(&signature);
                let inputs: Vec<(String, bool)> = item
                    .inputs
                    .iter()
                    .map(|p| (format_param_type(p), p.indexed.unwrap_or(false)))
                    .collect();

                let event = Event {
                    name: item.name.clone(),
                    topic: topic.clone(),
                    signature,
                    inputs,
                };
                
                events.insert(topic, event);
            }
            "error" => {
                let signature = build_function_signature(&item.name, &item.inputs);
                let selector = compute_selector(&signature);
                let inputs: Vec<String> = item.inputs.iter().map(format_param_type).collect();

                let err = Error {
                    name: item.name.clone(),
                    selector: selector.clone(),
                    signature,
                    inputs,
                };
                
                errors.insert(selector, err);
            }
            _ => {}
        }
    }

    ParsedAbi { functions, events, errors }
}

// ============================================================================
// ABI Loading
// ============================================================================

fn is_address(s: &str) -> bool {
    s.starts_with("0x") && s.len() == 42 && s[2..].chars().all(|c| c.is_ascii_hexdigit())
}

fn get_etherscan_base_url(chain: &str) -> &'static str {
    match chain {
        "mainnet" | "ethereum" => "https://api.etherscan.io",
        "goerli" => "https://api-goerli.etherscan.io",
        "sepolia" => "https://api-sepolia.etherscan.io",
        "polygon" => "https://api.polygonscan.com",
        "arbitrum" => "https://api.arbiscan.io",
        "optimism" => "https://api-optimistic.etherscan.io",
        "base" => "https://api.basescan.org",
        "bsc" | "bnb" => "https://api.bscscan.com",
        _ => "https://api.etherscan.io",
    }
}

#[derive(Deserialize)]
struct EtherscanResponse {
    status: String,
    message: String,
    result: serde_json::Value,
}

fn fetch_from_etherscan(
    address: &str,
    api_key: &str,
    chain: &str,
) -> Result<Vec<AbiItem>, AbiDiffError> {
    let base_url = get_etherscan_base_url(chain);
    let url = format!(
        "{}/api?module=contract&action=getabi&address={}&apikey={}",
        base_url, address, api_key
    );

    let client = reqwest::blocking::Client::new();
    let response: EtherscanResponse = client.get(&url).send()?.json()?;

    if response.status != "1" {
        return Err(AbiDiffError::Etherscan(format!(
            "{}: {}",
            response.message,
            response.result.as_str().unwrap_or("Unknown error")
        )));
    }

    // Result is a JSON string containing the ABI
    let abi_str = response.result.as_str().ok_or_else(|| {
        AbiDiffError::Etherscan("Invalid ABI format in response".to_string())
    })?;

    let abi: Vec<AbiItem> = serde_json::from_str(abi_str)?;
    Ok(abi)
}

fn load_abi_from_file(path: &str) -> Result<Vec<AbiItem>, AbiDiffError> {
    let content = fs::read_to_string(path)?;
    let json: serde_json::Value = serde_json::from_str(&content)?;

    // Handle different formats:
    // 1. Direct ABI array: [...]
    // 2. Hardhat/Forge artifact: { "abi": [...] }
    // 3. Truffle artifact: { "abi": [...] }
    
    if json.is_array() {
        let abi: Vec<AbiItem> = serde_json::from_value(json)?;
        Ok(abi)
    } else if let Some(obj) = json.as_object() {
        if let Some(abi_val) = obj.get("abi") {
            let abi: Vec<AbiItem> = serde_json::from_value(abi_val.clone())?;
            Ok(abi)
        } else {
            Err(AbiDiffError::Etherscan("No 'abi' field found in artifact".to_string()))
        }
    } else {
        Err(AbiDiffError::Etherscan("Invalid ABI format".to_string()))
    }
}

fn load_abi(source: &str, api_key: Option<&str>, chain: &str) -> Result<Vec<AbiItem>, AbiDiffError> {
    if is_address(source) {
        let key = api_key.ok_or(AbiDiffError::MissingApiKey)?;
        fetch_from_etherscan(source, key, chain)
    } else if Path::new(source).exists() {
        load_abi_from_file(source)
    } else {
        Err(AbiDiffError::Etherscan(format!(
            "Source not found: {}. Provide a file path or contract address.",
            source
        )))
    }
}

// ============================================================================
// Diff Logic
// ============================================================================

fn compare_abis(old: &ParsedAbi, new: &ParsedAbi) -> AbiDiff {
    let mut function_changes = Vec::new();
    let mut event_changes = Vec::new();
    let mut error_changes = Vec::new();
    let mut breaking = false;

    // --- Functions ---
    let old_selectors: HashSet<_> = old.functions.keys().collect();
    let new_selectors: HashSet<_> = new.functions.keys().collect();

    // Removed functions (BREAKING)
    for selector in old_selectors.difference(&new_selectors) {
        let func = old.functions.get(*selector).unwrap();
        function_changes.push(FunctionChange {
            change_type: ChangeType::Removed,
            name: func.name.clone(),
            old: Some(func.clone()),
            new: None,
            details: vec![format!("Selector {} removed", selector)],
        });
        breaking = true;
    }

    // Added functions (non-breaking)
    for selector in new_selectors.difference(&old_selectors) {
        let func = new.functions.get(*selector).unwrap();
        function_changes.push(FunctionChange {
            change_type: ChangeType::Added,
            name: func.name.clone(),
            old: None,
            new: Some(func.clone()),
            details: vec![],
        });
    }

    // Check for modified functions (same selector but different details)
    for selector in old_selectors.intersection(&new_selectors) {
        let old_func = old.functions.get(*selector).unwrap();
        let new_func = new.functions.get(*selector).unwrap();
        let mut details = Vec::new();

        // Same selector means inputs are the same, but check outputs and mutability
        if old_func.outputs != new_func.outputs {
            details.push(format!(
                "Return type changed: ({}) → ({})",
                old_func.outputs.join(", "),
                new_func.outputs.join(", ")
            ));
            breaking = true;
        }

        if old_func.state_mutability != new_func.state_mutability {
            details.push(format!(
                "State mutability changed: {} → {}",
                old_func.state_mutability, new_func.state_mutability
            ));
            // Mutability changes can be breaking (e.g., view → nonpayable)
            let old_mut = old_func.state_mutability.as_str();
            let new_mut = new_func.state_mutability.as_str();
            if (old_mut == "view" || old_mut == "pure") 
                && (new_mut != "view" && new_mut != "pure") 
            {
                breaking = true;
            }
        }

        if !details.is_empty() {
            function_changes.push(FunctionChange {
                change_type: ChangeType::Modified,
                name: old_func.name.clone(),
                old: Some(old_func.clone()),
                new: Some(new_func.clone()),
                details,
            });
        }
    }

    // --- Events ---
    let old_topics: HashSet<_> = old.events.keys().collect();
    let new_topics: HashSet<_> = new.events.keys().collect();

    for topic in old_topics.difference(&new_topics) {
        let event = old.events.get(*topic).unwrap();
        event_changes.push(EventChange {
            change_type: ChangeType::Removed,
            name: event.name.clone(),
            old: Some(event.clone()),
            new: None,
            details: vec!["Event signature removed".to_string()],
        });
        breaking = true;
    }

    for topic in new_topics.difference(&old_topics) {
        let event = new.events.get(*topic).unwrap();
        event_changes.push(EventChange {
            change_type: ChangeType::Added,
            name: event.name.clone(),
            old: None,
            new: Some(event.clone()),
            details: vec![],
        });
    }

    // Check indexed changes for events with same topic
    for topic in old_topics.intersection(&new_topics) {
        let old_event = old.events.get(*topic).unwrap();
        let new_event = new.events.get(*topic).unwrap();

        let old_indexed: Vec<_> = old_event.inputs.iter().map(|(_, idx)| *idx).collect();
        let new_indexed: Vec<_> = new_event.inputs.iter().map(|(_, idx)| *idx).collect();

        if old_indexed != new_indexed {
            event_changes.push(EventChange {
                change_type: ChangeType::Modified,
                name: old_event.name.clone(),
                old: Some(old_event.clone()),
                new: Some(new_event.clone()),
                details: vec!["Indexed parameters changed".to_string()],
            });
            breaking = true;
        }
    }

    // --- Errors ---
    let old_error_selectors: HashSet<_> = old.errors.keys().collect();
    let new_error_selectors: HashSet<_> = new.errors.keys().collect();

    for selector in old_error_selectors.difference(&new_error_selectors) {
        let err = old.errors.get(*selector).unwrap();
        error_changes.push(ErrorChange {
            change_type: ChangeType::Removed,
            name: err.name.clone(),
            old: Some(err.clone()),
            new: None,
            details: vec!["Error removed".to_string()],
        });
        // Removing errors is generally not breaking for callers
    }

    for selector in new_error_selectors.difference(&old_error_selectors) {
        let err = new.errors.get(*selector).unwrap();
        error_changes.push(ErrorChange {
            change_type: ChangeType::Added,
            name: err.name.clone(),
            old: None,
            new: Some(err.clone()),
            details: vec![],
        });
    }

    // Summary
    let summary = DiffSummary {
        functions_added: function_changes.iter().filter(|c| matches!(c.change_type, ChangeType::Added)).count(),
        functions_removed: function_changes.iter().filter(|c| matches!(c.change_type, ChangeType::Removed)).count(),
        functions_modified: function_changes.iter().filter(|c| matches!(c.change_type, ChangeType::Modified)).count(),
        events_added: event_changes.iter().filter(|c| matches!(c.change_type, ChangeType::Added)).count(),
        events_removed: event_changes.iter().filter(|c| matches!(c.change_type, ChangeType::Removed)).count(),
        events_modified: event_changes.iter().filter(|c| matches!(c.change_type, ChangeType::Modified)).count(),
        errors_added: error_changes.iter().filter(|c| matches!(c.change_type, ChangeType::Added)).count(),
        errors_removed: error_changes.iter().filter(|c| matches!(c.change_type, ChangeType::Removed)).count(),
        errors_modified: error_changes.iter().filter(|c| matches!(c.change_type, ChangeType::Modified)).count(),
    };

    AbiDiff {
        functions: function_changes,
        events: event_changes,
        errors: error_changes,
        breaking,
        summary,
    }
}

// ============================================================================
// Output Formatting
// ============================================================================

fn print_colored_diff(diff: &AbiDiff, verbose: bool) {
    println!();
    println!("{}", "═".repeat(70).dimmed());
    println!("  {}", "SOLIDITY ABI DIFF".bold());
    println!("{}", "═".repeat(70).dimmed());
    println!();

    // Summary
    if diff.breaking {
        println!("  {} {}", "✗".red().bold(), "BREAKING CHANGES DETECTED".red().bold());
    } else {
        println!("  {} {}", "✓".green().bold(), "NO BREAKING CHANGES".green().bold());
    }

    let s = &diff.summary;
    println!(
        "  Functions: {} added, {} removed, {} modified",
        format!("+{}", s.functions_added).green(),
        format!("-{}", s.functions_removed).red(),
        format!("~{}", s.functions_modified).yellow()
    );
    println!(
        "  Events:    {} added, {} removed, {} modified",
        format!("+{}", s.events_added).green(),
        format!("-{}", s.events_removed).red(),
        format!("~{}", s.events_modified).yellow()
    );
    println!(
        "  Errors:    {} added, {} removed, {} modified",
        format!("+{}", s.errors_added).green(),
        format!("-{}", s.errors_removed).red(),
        format!("~{}", s.errors_modified).yellow()
    );
    println!();

    // Functions
    let has_func_changes = !diff.functions.is_empty();
    if has_func_changes {
        println!("{}", "─".repeat(70).dimmed());
        println!("  {}", "FUNCTIONS".bold());
        println!("{}", "─".repeat(70).dimmed());
        println!();

        for change in &diff.functions {
            match change.change_type {
                ChangeType::Added => {
                    let func = change.new.as_ref().unwrap();
                    println!(
                        "  {} {} {}",
                        "+".green().bold(),
                        func.name.green(),
                        func.selector.dimmed()
                    );
                    if verbose {
                        println!("    {}", func.signature.dimmed());
                    }
                }
                ChangeType::Removed => {
                    let func = change.old.as_ref().unwrap();
                    println!(
                        "  {} {} {} {}",
                        "-".red().bold(),
                        func.name.red(),
                        func.selector.dimmed(),
                        "[BREAKING]".red().bold()
                    );
                    if verbose {
                        println!("    {}", func.signature.dimmed());
                    }
                }
                ChangeType::Modified => {
                    let old_func = change.old.as_ref().unwrap();
                    println!(
                        "  {} {} {}",
                        "~".yellow().bold(),
                        old_func.name.yellow(),
                        old_func.selector.dimmed()
                    );
                    for detail in &change.details {
                        println!("    {}", detail.dimmed());
                    }
                }
            }
        }
        println!();
    }

    // Events
    let has_event_changes = !diff.events.is_empty();
    if has_event_changes {
        println!("{}", "─".repeat(70).dimmed());
        println!("  {}", "EVENTS".bold());
        println!("{}", "─".repeat(70).dimmed());
        println!();

        for change in &diff.events {
            match change.change_type {
                ChangeType::Added => {
                    let event = change.new.as_ref().unwrap();
                    println!("  {} {}", "+".green().bold(), event.name.green());
                    if verbose {
                        println!("    {}", event.signature.dimmed());
                    }
                }
                ChangeType::Removed => {
                    let event = change.old.as_ref().unwrap();
                    println!(
                        "  {} {} {}",
                        "-".red().bold(),
                        event.name.red(),
                        "[BREAKING]".red().bold()
                    );
                    if verbose {
                        println!("    {}", event.signature.dimmed());
                    }
                }
                ChangeType::Modified => {
                    let event = change.old.as_ref().unwrap();
                    println!("  {} {}", "~".yellow().bold(), event.name.yellow());
                    for detail in &change.details {
                        println!("    {}", detail.dimmed());
                    }
                }
            }
        }
        println!();
    }

    // Errors
    let has_error_changes = !diff.errors.is_empty();
    if has_error_changes {
        println!("{}", "─".repeat(70).dimmed());
        println!("  {}", "ERRORS".bold());
        println!("{}", "─".repeat(70).dimmed());
        println!();

        for change in &diff.errors {
            match change.change_type {
                ChangeType::Added => {
                    let err = change.new.as_ref().unwrap();
                    println!("  {} {} {}", "+".green().bold(), err.name.green(), err.selector.dimmed());
                }
                ChangeType::Removed => {
                    let err = change.old.as_ref().unwrap();
                    println!("  {} {} {}", "-".red().bold(), err.name.red(), err.selector.dimmed());
                }
                ChangeType::Modified => {
                    let err = change.old.as_ref().unwrap();
                    println!("  {} {}", "~".yellow().bold(), err.name.yellow());
                }
            }
        }
        println!();
    }

    if !has_func_changes && !has_event_changes && !has_error_changes {
        println!("  {}", "No changes detected.".dimmed());
        println!();
    }

    println!("{}", "═".repeat(70).dimmed());
    println!();
}

// ============================================================================
// Main
// ============================================================================

fn main() {
    let cli = Cli::parse();

    // Load ABIs
    let old_abi = match load_abi(&cli.old, cli.api_key.as_deref(), &cli.chain) {
        Ok(abi) => abi,
        Err(e) => {
            eprintln!("{} Failed to load old ABI: {}", "Error:".red().bold(), e);
            std::process::exit(1);
        }
    };

    let new_abi = match load_abi(&cli.new, cli.api_key.as_deref(), &cli.chain) {
        Ok(abi) => abi,
        Err(e) => {
            eprintln!("{} Failed to load new ABI: {}", "Error:".red().bold(), e);
            std::process::exit(1);
        }
    };

    // Parse ABIs
    let old_parsed = parse_abi(&old_abi);
    let new_parsed = parse_abi(&new_abi);

    // Compare
    let diff = compare_abis(&old_parsed, &new_parsed);

    // Output
    if cli.json {
        let json = serde_json::to_string_pretty(&diff).unwrap();
        println!("{}", json);
    } else {
        print_colored_diff(&diff, cli.verbose);
    }

    // Exit with non-zero if breaking changes
    if diff.breaking {
        std::process::exit(1);
    }
}
