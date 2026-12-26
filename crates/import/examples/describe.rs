fn main() {
    let dir = std::env::args().nth(1).expect("path of the leveldb folder");
    match termirust_import::termius::describe(dir.as_ref()) {
        Ok(text) => print!("{text}"),
        Err(err) => eprintln!("{err}"),
    }
}
