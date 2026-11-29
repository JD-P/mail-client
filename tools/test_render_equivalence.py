import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from render_equivalence import (
    compare_render_trace,
    element_geometry,
    validate_security_contract,
)


class RenderTraceTests(unittest.TestCase):
    def setUp(self):
        self.reference = {
            'nodes': [
                {'id': 0, 'kind': 9, 'tag': '', 'text': '', 'attrs': [], 'children': [1], 'parent': None},
                {
                    'id': 1,
                    'kind': 1,
                    'tag': 'a',
                    'text': '',
                    'attrs': [['href', '#safe']],
                    'children': [2],
                    'parent': 0,
                    'rect': {'x': 1, 'y': 2, 'w': 3, 'h': 4},
                    'link_target': '#safe',
                    'client_rects': [{'x': 1, 'y': 2, 'w': 3, 'h': 4}],
                },
                {
                    'id': 2,
                    'kind': 3,
                    'tag': '',
                    'text': 'mail',
                    'attrs': [],
                    'children': [],
                    'parent': 1,
                    'text_rects': [{'x': 1, 'y': 2, 'w': 3, 'h': 4}],
                },
            ]
        }
        lizard_nodes = copy.deepcopy(self.reference['nodes'])
        kinds = {9: 'Document', 1: 'Element', 3: 'Text', 8: 'Comment'}
        for node in lizard_nodes:
            node.pop('id')
            node['kind'] = kinds[node['kind']]
        self.ours = {
            'document': {
                'source_bytes': 4,
                'stylesheets': [],
                'nodes': lizard_nodes,
            },
            'limits': {
                'html_bytes': 100,
                'nodes': 10,
                'primitives': 10,
                'glyphs': 10,
                'steps': 100,
            },
            'scene': {
                'width': 6000,
                'height': 3000,
                'work_remaining': 50,
                'boxes': [
                    None,
                    {'node': 1, 'border': {'x': 60, 'y': 120, 'w': 180, 'h': 240}},
                    None,
                ],
                'primitives': [
                    {
                        'draw': {
                            'Text': {
                                'node': 2,
                                'x': 60,
                                'baseline': 300,
                                'run': {
                                    'ascent': 180,
                                    'descent': 60,
                                    'width': 180,
                                    'glyphs': [],
                                },
                            }
                        }
                    }
                ],
                'links': [
                    {
                        'node': 1,
                        'target': '#safe',
                        'rectangles': [{'x': 60, 'y': 120, 'w': 180, 'h': 240}],
                    }
                ],
            },
        }

    def test_canonical_text_link_and_geometry_trace_matches(self):
        matched, differences = compare_render_trace(self.ours, self.reference, 100, 50)
        self.assertTrue(matched)
        self.assertEqual(differences, [])
        compared, geometry = element_geometry(self.ours, self.reference, True)
        self.assertEqual(compared, 1)
        self.assertEqual(geometry, [])

    def test_line_fragment_difference_is_material_trace_evidence(self):
        self.ours['scene']['primitives'][0]['draw']['Text']['run']['width'] += 1
        matched, differences = compare_render_trace(self.ours, self.reference, 100, 50)
        self.assertFalse(matched)
        self.assertEqual([difference['field'] for difference in differences], ['text_fragments'])

    def test_text_trace_normalizes_private_runs_and_nonpainted_text(self):
        original = self.ours['scene']['primitives'].pop()
        text = original['draw']['Text']
        first = copy.deepcopy(original)
        first['draw']['Text']['run']['width'] = 60
        second = copy.deepcopy(original)
        second['draw']['Text']['x'] = text['x'] + 60
        second['draw']['Text']['run']['width'] = text['run']['width'] - 60
        self.ours['scene']['primitives'].extend((first, second))
        matched, differences = compare_render_trace(self.ours, self.reference, 100, 50)
        self.assertTrue(matched)
        self.assertEqual(differences, [])

        self.reference['nodes'][2]['text_traceable'] = False
        self.ours['scene']['primitives'] = [
            original,
            {
                'draw': {
                    'Text': {
                        **copy.deepcopy(text),
                        'node': 1,
                    }
                }
            },
        ]
        matched, differences = compare_render_trace(self.ours, self.reference, 100, 50)
        self.assertTrue(matched)
        self.assertEqual(differences, [])

    def test_zero_area_link_fragments_are_not_actionable(self):
        self.reference['nodes'][1]['client_rects'].insert(
            0, {'x': 0, 'y': 0, 'w': 0, 'h': 0}
        )
        matched, differences = compare_render_trace(self.ours, self.reference, 100, 50)
        self.assertTrue(matched)
        self.assertEqual(differences, [])

    def test_worker_contract_checks_budgets_and_link_ownership(self):
        matched, reasons = validate_security_contract(self.ours, 4, 100, 50, 50)
        self.assertTrue(matched)
        self.assertEqual(reasons, [])
        self.ours['scene']['links'][0]['target'] = 'https://attacker.invalid/'
        matched, reasons = validate_security_contract(self.ours, 4, 100, 50, 50)
        self.assertFalse(matched)
        self.assertIn('link metadata is not owned by its DOM anchor', reasons)

    def test_worker_contract_rejects_malformed_owned_arenas(self):
        malformed = copy.deepcopy(self.ours)
        malformed['document']['nodes'][2]['parent'] = 0
        matched, reasons = validate_security_contract(malformed, 4, 100, 50, 50)
        self.assertFalse(matched)
        self.assertIn('inconsistent document tree', reasons)

        malformed = copy.deepcopy(self.ours)
        malformed['scene']['boxes'][1]['border']['w'] = 'wide'
        matched, reasons = validate_security_contract(malformed, 4, 100, 50, 50)
        self.assertFalse(matched)
        self.assertIn('malformed box metadata', reasons)

        malformed = copy.deepcopy(self.ours)
        malformed['scene']['primitives'][0]['draw']['Text']['run']['width'] = None
        matched, reasons = validate_security_contract(malformed, 4, 100, 50, 50)
        self.assertFalse(matched)
        self.assertIn('malformed glyph run', reasons)

    def test_unit_display_commands_do_not_masquerade_as_text(self):
        self.ours['scene']['primitives'].append({'draw': 'EndOpacity'})
        matched, differences = compare_render_trace(self.ours, self.reference, 100, 50)
        self.assertTrue(matched)
        self.assertEqual(differences, [])
        matched, reasons = validate_security_contract(self.ours, 4, 100, 50, 50)
        self.assertTrue(matched)
        self.assertEqual(reasons, [])

    def test_scroll_canvas_is_not_confused_with_viewport_height(self):
        self.reference['scrollHeight'] = 73
        self.ours['scene']['height'] = 4350
        matched, differences = compare_render_trace(self.ours, self.reference, 100, 50)
        self.assertTrue(matched)
        self.assertEqual(differences, [])
        matched, reasons = validate_security_contract(self.ours, 4, 100, 50, 73)
        self.assertTrue(matched)
        self.assertEqual(reasons, [])

        # A disagreement with Gecko's independently measured scroll height is
        # a material conformance failure, not evidence that the worker broke
        # its bounded-output contract.
        self.reference['scrollHeight'] = 74
        matched, differences = compare_render_trace(self.ours, self.reference, 100, 50)
        self.assertFalse(matched)
        self.assertEqual([difference['field'] for difference in differences], ['canvas'])
        matched, reasons = validate_security_contract(self.ours, 4, 100, 50, 74)
        self.assertTrue(matched)
        self.assertEqual(reasons, [])

        self.reference['scrollHeight'] = 40
        self.ours['scene']['height'] = 3000
        matched, differences = compare_render_trace(self.ours, self.reference, 100, 50)
        self.assertTrue(matched)
        self.assertEqual(differences, [])
        matched, reasons = validate_security_contract(self.ours, 4, 100, 50, 40)
        self.assertTrue(matched)
        self.assertEqual(reasons, [])


if __name__ == '__main__':
    unittest.main()
