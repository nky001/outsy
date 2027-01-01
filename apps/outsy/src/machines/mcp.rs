//! The same operations as MCP tools, over stdin and stdout, for one identity:
//! give an agent's home to the agent and it can do what the agent may.

use super::*;
use serde_json::{json, Value};
use std::io::{BufRead, Write};

const PROTOCOL: &str = "2025-06-18";

fn tools() -> Value {
    let machine =
        json!({"type": "string", "description": "Machine name, as list_machines gives it"});
    json!([
        {
            "name": "list_machines",
            "description": "The machines this identity may use: whether each is up, which accounts, and whether commands wait for a person's approval.",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "check_access",
            "description": "Whether a command on a machine would be allowed, and whether it would wait for approval. Runs nothing.",
            "inputSchema": {"type": "object", "properties": {"machine": machine}, "required": ["machine"]}
        },
        {
            "name": "run_command",
            "description": "Run a command on a machine and return its exit code and output. The command is a list of words and is not read by a shell: use [\"sh\",\"-c\",...] for pipes. If the answer's state is 'running' or 'pending', call get_job with the same id; never send the command again under a new id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "machine": machine,
                    "command": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                    "job": {"type": "string", "description": "Your own name for this job (a-z, 0-9, '-'). The same name never runs twice."},
                    "stdin": {"type": "string"},
                    "timeout_seconds": {"type": "integer", "default": 600}
                },
                "required": ["machine", "command"]
            }
        },
        {
            "name": "get_job",
            "description": "Wait for a job started earlier and return its state and output.",
            "inputSchema": {
                "type": "object",
                "properties": {"machine": machine, "job": {"type": "string"}},
                "required": ["machine", "job"]
            }
        }
    ])
}

fn call(home: &Home, name: &str, args: &Value) -> Result<Value> {
    let text = |key: &str| {
        args[key]
            .as_str()
            .ok_or_else(|| invalid(format!("'{key}' is required")))
    };
    let run = |job: Option<&str>, command: &[String]| {
        reach::execute(
            home,
            &reach::Run {
                machine: text("machine")?,
                account: None,
                job,
                command,
                stdin: args["stdin"].as_str().map(str::to_string),
                timeout: args["timeout_seconds"].as_u64().unwrap_or(600),
                limit: 32 * 1024,
                wait_approval: 0,
            },
        )
    };
    match name {
        "list_machines" => Ok(json!({"machines": reach::machines(home, true)?})),
        "check_access" => reach::check(home, text("machine")?, None),
        "run_command" => {
            let command: Vec<String> = args["command"]
                .as_array()
                .and_then(|a| {
                    a.iter()
                        .map(|v| v.as_str().map(str::to_string))
                        .collect::<Option<Vec<_>>>()
                })
                .filter(|c| !c.is_empty())
                .ok_or_else(|| invalid("'command' is a list of words"))?;
            run(args["job"].as_str(), &command)
        }
        "get_job" => run(Some(text("job")?), &[]),
        other => Err((Code::NotFound, format!("no tool '{other}'"))),
    }
}

/// The answer to one message; notifications get none.
fn respond(home: &Home, message: &Value) -> Option<Value> {
    let id = message.get("id")?.clone();
    let method = message["method"].as_str().unwrap_or_default();
    let result = match method {
        "initialize" => json!({
            "protocolVersion": message["params"]["protocolVersion"].as_str().unwrap_or(PROTOCOL),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "outsy", "version": env!("CARGO_PKG_VERSION")}
        }),
        "ping" => json!({}),
        "tools/list" => json!({"tools": tools()}),
        "tools/call" => {
            let params = &message["params"];
            let name = params["name"].as_str().unwrap_or_default();
            let (value, failed) = match call(home, name, &params["arguments"]) {
                Ok(v) => (v, false),
                Err((code, error)) => (json!({"code": code.as_str(), "error": error}), true),
            };
            json!({"content": [{"type": "text", "text": value.to_string()}], "isError": failed})
        }
        _ => {
            return Some(
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "unknown method"}}),
            )
        }
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

pub fn serve(home: &Home) -> Result<()> {
    let mut out = std::io::stdout();
    for line in std::io::stdin().lock().lines() {
        let line = line.map_err(|e| invalid(e.to_string()))?;
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if let Some(reply) = respond(home, &message) {
            writeln!(out, "{reply}")
                .and_then(|()| out.flush())
                .map_err(|e| invalid(e.to_string()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_handshake_lists_the_tools_and_ignores_notifications() {
        let home = Home("/nonexistent".into());
        let ask = |m: Value| respond(&home, &m);
        let hello = ask(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}));
        assert_eq!(hello.unwrap()["result"]["serverInfo"]["name"], "outsy");
        assert!(ask(json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).is_none());
        let list = ask(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})).unwrap();
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 4);
        let failed = ask(json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "check_access", "arguments": {"machine": "pi"}}}))
        .unwrap();
        assert_eq!(failed["result"]["isError"], true);
    }
}
