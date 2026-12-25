"""Only explicit paths between a response and a rendering argument are confirmed."""
import pytest
from gvskb.scanner import scan_path
from gvskb.scanners._ts_parse import load_languages

pytestmark = pytest.mark.skipif(not load_languages(), reason="optional JS grammar")


def confirmed(tmp_path, **files):
    for name, code in files.items():
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(code, encoding="utf-8")
    return [(f.location.file, f.location.line) for f in scan_path(tmp_path).findings
            if f.rule_id == "KISA-JS-INPUT-04" and f.confidence == "confirmed"]


def test_response_through_barrel_default_and_second_argument(tmp_path):
    hits = confirmed(tmp_path, **{
        "lib/http.ts": "export default async function load(){const r=await fetch('/demo');return r.json();}",
        "lib/index.ts": "export {default as read} from './http';",
        "format.ts": "export const column = (label: string, row: Row) => row.note;",
        "view.ts": """import * as client from './lib';
import {column as pick} from './format';
const item = await client.read();
el.innerHTML = pick('note', item);"""})
    assert hits == [("view.ts", 4)]


def test_call_across_modules_into_renderer(tmp_path):
    hits = confirmed(tmp_path, **{
        "view.js": """export function draw(target, value){
  target.innerHTML = value.note;
}""",
        "shared.js": """import {draw} from './view.js';
export function render(item){ draw(el, item); }""",
        "app.js": """import {render} from './shared.js';
const response = await fetch('/demo');
const row = await response.json();
render(row);"""})
    assert hits == [("view.js", 2)]


def test_then_json_and_shadowed_input(tmp_path):
    hits = confirmed(tmp_path, **{
        "load.js": "export default () => fetch('/demo').then(r => r.json());",
        "draw.js": "export function draw(x){ el.innerHTML = x.note; }",
        "ui.js": """import get from './load';
import {draw} from './draw';
draw(await get());"""})
    assert hits == [("draw.js", 1)]


def test_then_fixed_and_shadowed_fetch(tmp_path):
    assert not confirmed(tmp_path, **{
        "lib.js": """export function send(fetch){output(fetch('/demo'));}
export function output(item){el.innerHTML = item;}""",
        "app.js": """import {output} from './lib';
output(fetch('/demo').then(r => 'fixed'));"""})


def test_no_wrong_parameter_or_cleaned_value(tmp_path):
    assert not confirmed(tmp_path, **{
        "view.js": "export function draw(label, value){ el.innerHTML = value; }",
        "app.js": """import {draw} from './view';
const r = await fetch('/demo');
draw(r, 'fixed');
draw('title', DOMPurify.sanitize(r));"""})


def test_private_function_and_commented_import_are_not_proof(tmp_path):
    assert not confirmed(tmp_path, **{
        "http.js": """function load(){return fetch('/demo');}
export function download(){return fetch('/demo');}
const fixed = () => 'fixed';
export {fixed as load};""",
        "view.js": """import {load} from './http';
// import {download} from './http';
el.innerHTML = load();
footer.innerHTML = download();"""})


def test_cyclic_reexport_and_different_module_are_not_evidence(tmp_path):
    assert not confirmed(tmp_path, **{
        "one.js": "export {read} from './two';",
        "two.js": "export {read} from './one';",
        "unused.js": "export function read(){return fetch('/demo');}",
        "view.js": "import {read} from './one';\nel.innerHTML = read();"})
