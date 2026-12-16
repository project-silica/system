//! A tab hosts one unprivileged shell. Dispatch the generated Terminal
//! protocol locally. There is no console device or system-control service
//! in the path, and no transferable handles on this channel.
use super::Shell;
use alloc::{boxed::Box, string::String};
use silica_idl_rt::{CapList, MAX_MESSAGE, NoCap, Transport, TransportError};
use silica_protocols::console::terminal;

struct Tab<'a> {
    input: Option<&'a str>,
    output: &'a mut String,
    columns: u32,
    rows: u32,
}

impl terminal::Server<NoCap> for Tab<'_> {
    fn read_line(&mut self) -> terminal::ReadLineReply<'_> {
        let line = self.input.take();
        terminal::ReadLineReply { line: line.unwrap_or(""), busy: line.is_none() }
    }
    fn write(&mut self, text: &str) -> terminal::WriteReply {
        self.output.push_str(text);
        terminal::WriteReply {}
    }
    fn size(&mut self) -> terminal::SizeReply {
        terminal::SizeReply { columns: self.columns, rows: self.rows }
    }
}

impl Transport<NoCap> for Tab<'_> {
    type Message = Box<[u8]>;
    fn message() -> Self::Message {
        alloc::vec![0;MAX_MESSAGE].into_boxed_slice()
    }
    fn call(&mut self, msg: &mut [u8], len: usize, caps: CapList<NoCap>, reply_caps: &mut CapList<NoCap>) -> Result<usize, TransportError> {
        if self.output.len() > 65536 {
            return Err(TransportError::TooLarge);
        }
        let request = msg[..len].to_vec();
        Ok(terminal::dispatch(self, &request, caps, msg, reply_caps))
    }
}

impl Shell {
    /// Run one tab's edited line, retaining only its working directory.
    pub fn submit(&mut self, line: &str, columns: u32, rows: u32, home: u64, session: u64) -> String {
        let mut output = String::new();
        let console = Tab { input: Some(line), output: &mut output, columns, rows };
        self.run_line(&mut terminal::Client::from(console), home, session);
        if output.len() > 65536 {
            output.push_str("\nListing truncated");
        }
        output
    }
}
