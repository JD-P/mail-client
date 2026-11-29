"""Exact document pixels with explicit, bounded raster-only equivalence.

The ordinary document remains a strict oracle comparison.  A fixture may mark
an authored media rectangle where decoder/filter precision is allowed to vary,
but the rectangle itself never comes from Lizard's output.  Alpha, layout and
every pixel outside those rectangles remain exact.
"""
import math
from PIL import Image, ImageChops, ImageFilter, ImageStat


EXACT = 'EXACT'
EQUIVALENT = 'EQUIVALENT'
MATERIAL = 'MATERIAL'
UNSAFE = 'UNSAFE'


def rgba(source):
    return source.convert('RGBA') if isinstance(source, Image.Image) else Image.open(source).convert('RGBA')


def changed(image):
    return sum(any(pixel) for pixel in image.get_flattened_data())


def validate_tolerance(policy, size):
    required = {
        'regions',
        'edge_radius',
        'edge_threshold',
        'max_edge_channel_delta',
        'max_flat_channel_delta',
        'max_mean_channel_delta',
        'reason',
    }
    if set(policy) != required or not isinstance(policy['reason'], str) or not policy['reason'].strip():
        raise ValueError('Image tolerance needs explicit regions, limits and a reason')
    for key in ('edge_threshold', 'max_edge_channel_delta', 'max_flat_channel_delta', 'max_mean_channel_delta'):
        value = policy[key]
        if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 255:
            raise ValueError('Invalid image tolerance limit')
    if type(policy['edge_radius']) is not int or not 0 <= policy['edge_radius'] <= 4:
        raise ValueError('Image edge radius must be an integer from 0 through 4')
    regions = policy['regions']
    if not isinstance(regions, list) or not 1 <= len(regions) <= 32:
        raise ValueError('Image tolerance needs 1..32 fixture-authored regions')
    boxes = []
    for region in regions:
        if not isinstance(region, list) or len(region) != 4 or any(type(n) is not int for n in region):
            raise ValueError('Image region must be integer x,y,width,height')
        x, y, w, h = region
        if min(x, y) < 0 or min(w, h) <= 0 or x + w > size[0] or y + h > size[1]:
            raise ValueError('Image region outside the reference viewport')
        box = (x, y, x + w, y + h)
        if any(max(x, a) < min(x + w, c) and max(y, b) < min(y + h, d) for a, b, c, d in boxes):
            raise ValueError('Image tolerance regions must not overlap')
        boxes.append(box)
    return boxes


def reference_edge_mask(reference, threshold, radius):
    """Return edges derived solely from the independently rendered reference."""

    rgb = reference.convert('RGB')
    width, height = rgb.size
    source = rgb.load()
    mask = Image.new('L', rgb.size, 0)
    target = mask.load()
    for y in range(height):
        for x in range(width):
            pixel = source[x, y]
            edge = False
            for ox, oy in ((-1, 0), (1, 0), (0, -1), (0, 1)):
                nx, ny = x + ox, y + oy
                if 0 <= nx < width and 0 <= ny < height:
                    neighbor = source[nx, ny]
                    if max(abs(pixel[channel] - neighbor[channel]) for channel in range(3)) >= threshold:
                        edge = True
                        break
            if edge:
                target[x, y] = 255
    if radius:
        mask = mask.filter(ImageFilter.MaxFilter(radius * 2 + 1))
    return mask


def region_equivalence(candidate, reference, edge_mask, policy):
    """Measure one authored media region without consulting observed diffs."""

    diff = ImageChops.difference(candidate, reference)
    rgb = diff.convert('RGB')
    edge = edge_mask.load()
    pixels = rgb.load()
    edge_max = flat_max = changed_edge = changed_flat = 0
    for y in range(rgb.height):
        for x in range(rgb.width):
            delta = max(pixels[x, y])
            if edge[x, y]:
                edge_max = max(edge_max, delta)
                changed_edge += delta != 0
            else:
                flat_max = max(flat_max, delta)
                changed_flat += delta != 0
    means = ImageStat.Stat(rgb).mean
    within = (
        edge_max <= policy['max_edge_channel_delta']
        and flat_max <= policy['max_flat_channel_delta']
        and all(value <= policy['max_mean_channel_delta'] for value in means)
    )
    return {
        'different_pixels': changed(diff),
        'edge_pixels': sum(value != 0 for value in edge_mask.get_flattened_data()),
        'changed_edge_pixels': changed_edge,
        'changed_flat_pixels': changed_flat,
        'max_edge_rgb_delta': edge_max,
        'max_flat_rgb_delta': flat_max,
        'mean_rgb_delta': means,
        'within_limits': within,
    }


def compare(a, b, image_tolerance=None):
    a, b = rgba(a), rgba(b)
    if a.size != b.size:
        return {'size_mismatch': [a.size, b.size], 'passed': False, 'image_tolerance_pass': False}, None
    diff = ImageChops.difference(a, b)
    alpha = diff.getchannel('A')
    visual = Image.merge('RGB', tuple(ImageChops.lighter(diff.getchannel(c), alpha) for c in 'RGB'))
    metrics = {
        'different_pixels': changed(diff),
        'max_difference': max(high for low, high in diff.getextrema()),
        'mean_rgb_error': ImageStat.Stat(diff.convert('RGB')).mean,
        'passed': not diff.getbbox(alpha_only=False),
        'image_tolerance_pass': False,
    }
    if image_tolerance is not None:
        boxes = validate_tolerance(image_tolerance, a.size)
        outside = diff.copy()
        measured = []
        full_edge_mask = reference_edge_mask(
            b,
            image_tolerance['edge_threshold'],
            image_tolerance['edge_radius'],
        )
        for region, box in zip(image_tolerance['regions'], boxes):
            region_metrics = region_equivalence(
                a.crop(box),
                b.crop(box),
                full_edge_mask.crop(box),
                image_tolerance,
            )
            measured.append({'region': region, **region_metrics})
            outside.paste((0, 0, 0, 0), box)
        details = {
            'reason': image_tolerance['reason'],
            'edge_radius': image_tolerance['edge_radius'],
            'edge_threshold': image_tolerance['edge_threshold'],
            'max_edge_channel_delta': image_tolerance['max_edge_channel_delta'],
            'max_flat_channel_delta': image_tolerance['max_flat_channel_delta'],
            'max_mean_channel_delta': image_tolerance['max_mean_channel_delta'],
            'regions': measured,
            'outside_different_pixels': changed(outside),
            'alpha_exact': alpha.getbbox() is None,
        }
        metrics['image_tolerance'] = details
        metrics['image_tolerance_pass'] = details['outside_different_pixels'] == 0 and details['alpha_exact'] and all(r['within_limits'] for r in measured)
    return metrics, visual


def classification(
    metrics,
    dom_match,
    geometry_match,
    trace_match=True,
    security_match=True,
    execution_ok=True,
):
    if not execution_ok or not security_match:
        return UNSAFE
    structure = bool(dom_match and geometry_match and trace_match)
    if structure and metrics.get('passed'):
        return EXACT
    if structure and metrics.get('image_tolerance_pass'):
        return EQUIVALENT
    return MATERIAL


def acceptance(
    metrics,
    dom_match,
    geometry_match,
    trace_match=True,
    security_match=True,
    execution_ok=True,
):
    result = classification(
        metrics,
        dom_match,
        geometry_match,
        trace_match,
        security_match,
        execution_ok,
    )
    return {
        'classification': result,
        'strict_pass': result == EXACT,
        'policy_pass': result in (EXACT, EQUIVALENT),
        'accepted_with_image_tolerance': result == EQUIVALENT,
    }
