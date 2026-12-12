//! "Did you mean ...?" for unknown sites and services.

use outsy_model::Code;
use outsy_node::ipc::{DiscoverEntry, Request, Response};
use outsy_node::Paths;

pub fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let sub = prev[j] + usize::from(ca != cb);
            cur.push(sub.min(prev[j + 1] + 1).min(cur[j] + 1));
        }
        prev = cur;
    }
    prev[b.len()]
}

/// Up to three candidates close to `input`, best first. A candidate is close
/// when it is a prefix/substring match or within roughly a third of its length in edits.
pub fn closest(input: &str, candidates: &[String]) -> Vec<String> {
    let inp = input.to_lowercase();
    let mut scored: Vec<(usize, &String)> = candidates
        .iter()
        .filter_map(|c| {
            let lc = c.to_lowercase();
            if lc == inp {
                return None;
            }
            let d = levenshtein(&inp, &lc);
            let limit = (inp.len().max(lc.len()) / 3).max(2);
            if d <= limit {
                Some((d, c))
            } else if !inp.is_empty() && (lc.contains(&inp) || inp.contains(&lc)) {
                Some((limit + 1, c))
            } else {
                None
            }
        })
        .collect();
    scored.sort();
    scored.dedup_by(|a, b| a.1 == b.1);
    scored.into_iter().take(3).map(|(_, c)| c.clone()).collect()
}

pub fn suggestion_line(kind: &str, input: &str, candidates: &[String]) -> Option<String> {
    let c = closest(input, candidates);
    if c.is_empty() {
        None
    } else {
        Some(format!(
            "hint: no {kind} '{input}'. Did you mean {}?",
            c.iter()
                .map(|s| format!("'{s}'"))
                .collect::<Vec<_>>()
                .join(" or ")
        ))
    }
}

fn visible(paths: &Paths) -> Vec<DiscoverEntry> {
    match crate::client::try_call(
        paths,
        &Request::Discover {
            site: None,
            dns_sd: None,
        },
    ) {
        Some(Response::Discover { entries, .. }) => entries,
        _ => vec![],
    }
}

/// Print a hint on stderr for not-found answers. Never changes exit codes.
pub fn hint(paths: &Paths, req: &Request, resp: &Response) {
    let (site, service, code) = match (req, resp) {
        (Request::Explain { site, service, .. }, Response::Explain(e)) => {
            (site, Some(service), e.result)
        }
        (Request::Resolve { site, name, .. }, Response::Resolve(a)) => (site, Some(name), a.code),
        _ => return,
    };
    if !matches!(code, Code::NotFound | Code::ServiceAbsent) {
        return;
    }
    let entries = visible(paths);
    let mut sites: Vec<String> = entries.iter().map(|e| e.site.clone()).collect();
    sites.sort();
    sites.dedup();
    let line = if !sites.contains(site) {
        suggestion_line("site", site, &sites)
    } else {
        let names: Vec<String> = entries
            .iter()
            .filter(|e| &e.site == site)
            .map(|e| e.name.clone())
            .collect();
        service.and_then(|s| suggestion_line("service", s, &names))
    };
    if let Some(l) = line {
        eprintln!("{l}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn distance() {
        assert_eq!(levenshtein("printer", "printer"), 0);
        assert_eq!(levenshtein("printr", "printer"), 1);
        assert_eq!(levenshtein("", "abc"), 3);
    }

    #[test]
    fn typos_are_suggested_best_first() {
        let c = v(&["printer", "camera", "workshop", "home"]);
        assert_eq!(closest("printr", &c), vec!["printer"]);
        assert_eq!(closest("wokshop", &c), vec!["workshop"]);
        assert_eq!(closest("hom", &c), vec!["home"]);
    }

    #[test]
    fn unrelated_and_exact_are_not_suggested() {
        let c = v(&["printer", "camera"]);
        assert!(closest("zzzzzz", &c).is_empty());
        assert!(closest("printer", &c).is_empty());
    }

    #[test]
    fn line_format() {
        let c = v(&["workshop", "home"]);
        assert_eq!(
            suggestion_line("site", "wokshop", &c).as_deref(),
            Some("hint: no site 'wokshop'. Did you mean 'workshop'?")
        );
        assert!(suggestion_line("site", "qqqqqq", &c).is_none());
    }
}
