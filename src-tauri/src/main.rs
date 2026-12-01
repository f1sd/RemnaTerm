// RemnaTerm — SSH-терминал для Windows 11.
// Copyright (C) 2026 f1sd. Распространяется по лицензии GPL-3.0-only.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    remnaterm_lib::run()
}
