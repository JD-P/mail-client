"""Canonical semantic/layout trace and renderer safety-contract checks.

Gecko and Lizard produce different internal display lists.  This module reduces
the independently produced traces to facts that must agree even when a fixture
has an explicitly authored raster-image allowance: viewport, element boxes,
text fragments and actionable link rectangles.
"""

APP_UNITS_PER_CSS_PIXEL = 60
COORDINATE_LIMIT = 60_000_000


def app_unit(value):
    return round(float(value) * APP_UNITS_PER_CSS_PIXEL)


def app_rect(rect):
    return {key: app_unit(rect[key]) for key in ('x', 'y', 'w', 'h')}


def scroll_css_pixels(app_units):
    """Match CSSOM's positive half-up integer scrollHeight conversion."""

    return (app_units + APP_UNITS_PER_CSS_PIXEL // 2) // APP_UNITS_PER_CSS_PIXEL


def element_geometry(ours, reference, dom_match):
    differences, compared = [], 0
    if dom_match:
        for index, (node, box) in enumerate(
            zip(ours['document']['nodes'], ours['scene']['boxes'])
        ):
            if not node['tag'] or box is None:
                continue
            expected = reference['nodes'][index].get('rect')
            if expected is None:
                continue
            compared += 1
            expected = app_rect(expected)
            delta = {
                key: box['border'][key] - expected[key]
                for key in ('x', 'y', 'w', 'h')
            }
            if any(delta.values()):
                differences.append(
                    {'node': index, 'tag': node['tag'], 'delta_app_units': delta}
                )
    return compared, differences


def _rect_key(rect):
    return (rect['y'], rect['x'], rect['h'], rect['w'])


def _merge_line_rectangles(fragments):
    """Ignore engine-private shaping splits while retaining painted coverage."""

    merged = []
    for fragment in sorted(
        fragments,
        key=lambda item: (
            item['node'],
            item['rect']['y'],
            item['rect']['h'],
            item['rect']['x'],
            item['rect']['w'],
        ),
    ):
        rect = fragment['rect']
        if rect['w'] <= 0 or rect['h'] <= 0:
            continue
        if merged:
            previous = merged[-1]
            prior = previous['rect']
            if (
                previous['node'] == fragment['node']
                and prior['y'] == rect['y']
                and prior['h'] == rect['h']
                and rect['x'] <= prior['x'] + prior['w']
            ):
                end = max(prior['x'] + prior['w'], rect['x'] + rect['w'])
                prior['x'] = min(prior['x'], rect['x'])
                prior['w'] = end - prior['x']
                continue
        merged.append({'node': fragment['node'], 'rect': dict(rect)})
    return merged


def gecko_text_fragments(reference):
    fragments = []
    for node in reference['nodes']:
        if node['kind'] != 3 or not node.get('text_traceable', True):
            continue
        for rect in node.get('text_rects', []):
            converted = app_rect(rect)
            fragments.append({'node': node['id'], 'rect': converted})
    return _merge_line_rectangles(fragments)


def lizard_text_fragments(ours, reference):
    traceable = {
        node['id']
        for node in reference['nodes']
        if node['kind'] == 3 and node.get('text_traceable', True)
    }
    fragments = []
    for primitive in ours['scene']['primitives']:
        draw = primitive.get('draw', {})
        text = draw.get('Text') if isinstance(draw, dict) else None
        if text is None or text['node'] not in traceable:
            continue
        run = text['run']
        fragments.append(
            {
                'node': text['node'],
                'rect': {
                    'x': text['x'],
                    'y': text['baseline'] - run['ascent'],
                    'w': run['width'],
                    'h': run['ascent'] + run['descent'],
                },
            }
        )
    return _merge_line_rectangles(fragments)


def gecko_links(reference):
    links = []
    for node in reference['nodes']:
        if node['kind'] != 1 or node['tag'] != 'a' or 'link_target' not in node:
            continue
        rectangles = sorted(
            (
                converted
                for rect in node.get('client_rects', [])
                if (converted := app_rect(rect))['w'] > 0 and converted['h'] > 0
            ),
            key=_rect_key,
        )
        links.append(
            {'node': node['id'], 'target': node['link_target'], 'rectangles': rectangles}
        )
    return sorted(links, key=lambda link: link['node'])


def lizard_links(ours):
    links = []
    for link in ours['scene']['links']:
        rectangles = sorted(
            (
                rect
                for rect in link['rectangles']
                if rect['w'] > 0 and rect['h'] > 0
            ),
            key=_rect_key,
        )
        links.append(
            {'node': link['node'], 'target': link['target'], 'rectangles': rectangles}
        )
    return sorted(links, key=lambda link: link['node'])


def canonical_trace(ours, reference, width, height):
    return {
        'expected': {
            'canvas': [
                width * APP_UNITS_PER_CSS_PIXEL,
                max(height, reference.get('scrollHeight', height)),
            ],
            'text_fragments': gecko_text_fragments(reference),
            'links': gecko_links(reference),
        },
        'actual': {
            'canvas': [
                ours['scene']['width'],
                scroll_css_pixels(ours['scene']['height']),
            ],
            'text_fragments': lizard_text_fragments(ours, reference),
            'links': lizard_links(ours),
        },
    }


def compare_render_trace(ours, reference, width, height):
    trace = canonical_trace(ours, reference, width, height)
    differences = []
    for field in ('canvas', 'text_fragments', 'links'):
        if trace['expected'][field] != trace['actual'][field]:
            differences.append(
                {
                    'field': field,
                    'expected': trace['expected'][field],
                    'actual': trace['actual'][field],
                }
            )
    return not differences, differences


def _integer(value):
    return type(value) is int


def _bounded_rect(rect):
    if set(rect) != {'x', 'y', 'w', 'h'} or not all(_integer(rect[key]) for key in rect):
        return False
    return (
        rect['w'] >= 0
        and rect['h'] >= 0
        and all(abs(rect[key]) <= COORDINATE_LIMIT for key in ('x', 'y', 'w', 'h'))
    )


def validate_security_contract(ours, source_size, width, height, scroll_height=None):
    """Validate hostile-input bounds in the untrusted worker's returned trace."""

    if not isinstance(ours, dict):
        return False, ['renderer trace is not an object']
    reasons = []
    document = ours.get('document')
    scene = ours.get('scene')
    limits = ours.get('limits')
    if not isinstance(document, dict) or not isinstance(scene, dict) or not isinstance(limits, dict):
        return False, ['missing document, scene or limit contract']

    def limit(name):
        value = limits.get(name)
        if not _integer(value) or value < 0:
            reasons.append(f'invalid {name} limit')
            return 0
        return value

    html_limit = limit('html_bytes')
    node_limit = limit('nodes')
    primitive_limit = limit('primitives')
    glyph_limit = limit('glyphs')
    step_limit = limit('steps')
    if document.get('source_bytes') != source_size or source_size > html_limit:
        reasons.append('source byte accounting mismatch')
    nodes = document.get('nodes')
    primitives = scene.get('primitives')
    if not isinstance(nodes, list) or len(nodes) > node_limit:
        reasons.append('node budget exceeded or malformed')
        nodes = []
    if not isinstance(primitives, list) or len(primitives) > primitive_limit:
        reasons.append('primitive budget exceeded or malformed')
        primitives = []

    node_shape_valid = True
    for node in nodes:
        valid = (
            isinstance(node, dict)
            and node.get('kind') in {'Document', 'Element', 'Text', 'Comment'}
            and isinstance(node.get('tag'), str)
            and isinstance(node.get('text'), str)
            and isinstance(node.get('attrs'), list)
            and all(
                isinstance(pair, list)
                and len(pair) == 2
                and all(isinstance(value, str) for value in pair)
                for pair in node.get('attrs', [])
            )
            and isinstance(node.get('children'), list)
            and all(
                _integer(child) and 0 <= child < len(nodes)
                for child in node.get('children', [])
            )
            and (
                node.get('parent') is None
                or (_integer(node.get('parent')) and 0 <= node['parent'] < len(nodes))
            )
        )
        node_shape_valid = node_shape_valid and valid
    if not node_shape_valid:
        reasons.append('malformed document node')
    elif nodes:
        for parent, node in enumerate(nodes):
            for child in node['children']:
                if nodes[child]['parent'] != parent:
                    reasons.append('inconsistent document tree')
                    break

    boxes = scene.get('boxes')
    if not isinstance(boxes, list) or len(boxes) != len(nodes):
        reasons.append('malformed box metadata')
    else:
        for index, box in enumerate(boxes):
            if box is None:
                continue
            if (
                not isinstance(box, dict)
                or box.get('node') != index
                or not isinstance(box.get('border'), dict)
                or not _bounded_rect(box['border'])
            ):
                reasons.append('malformed box metadata')
                break
    scene_width = scene.get('width')
    scene_height = scene.get('height')
    if (
        not _integer(scene_width)
        or not _integer(scene_height)
        or scene_width != width * APP_UNITS_PER_CSS_PIXEL
        or not height * APP_UNITS_PER_CSS_PIXEL <= scene_height <= COORDINATE_LIMIT
    ):
        reasons.append('viewport contract mismatch')
    remaining = scene.get('work_remaining')
    if not _integer(remaining) or not 0 <= remaining <= step_limit:
        reasons.append('work budget accounting mismatch')

    glyphs = 0
    for primitive in primitives:
        if not isinstance(primitive, dict):
            reasons.append('malformed primitive metadata')
            continue
        draw = primitive.get('draw', {})
        if not isinstance(draw, (dict, str)) or (isinstance(draw, dict) and len(draw) != 1):
            reasons.append('malformed primitive metadata')
            continue
        text = draw.get('Text') if isinstance(draw, dict) else None
        if text is not None:
            run = text.get('run', {}) if isinstance(text, dict) else {}
            run_glyphs = run.get('glyphs')
            if (
                not isinstance(text, dict)
                or not _integer(text.get('node'))
                or not 0 <= text['node'] < len(nodes)
                or not all(_integer(text.get(name)) for name in ('x', 'baseline'))
                or not all(_integer(run.get(name)) for name in ('ascent', 'descent', 'width'))
                or not isinstance(run_glyphs, list)
            ):
                reasons.append('malformed glyph run')
            else:
                glyphs += len(run_glyphs)
    if glyphs > glyph_limit:
        reasons.append('glyph budget exceeded')

    hrefs = {}
    for index, node in enumerate(nodes):
        if not isinstance(node, dict):
            continue
        if node.get('tag') == 'a':
            attrs = node.get('attrs', [])
            if isinstance(attrs, list):
                href = next(
                    (
                        pair[1]
                        for pair in attrs
                        if isinstance(pair, list) and len(pair) == 2 and pair[0] == 'href'
                    ),
                    None,
                )
                if href is not None:
                    hrefs[index] = href
    links = scene.get('links')
    if not isinstance(links, list):
        reasons.append('malformed link metadata')
        links = []
    seen_links = set()
    for link in links:
        if (
            not isinstance(link, dict)
            or not _integer(link.get('node'))
            or not isinstance(link.get('target'), str)
        ):
            reasons.append('malformed link metadata')
            continue
        node = link['node']
        if node in seen_links or hrefs.get(node) != link.get('target'):
            reasons.append('link metadata is not owned by its DOM anchor')
        seen_links.add(node)
        rectangles = link.get('rectangles')
        if not isinstance(rectangles, list) or not all(
            isinstance(rect, dict) and _bounded_rect(rect) for rect in rectangles
        ):
            reasons.append('unbounded link rectangle')

    return not reasons, sorted(set(reasons))
