# Graphical renderer conformance

Pixel identity remains useful as a reproducibility test, but it is not by
itself the definition of a correct email rendering. Minor decoder and sampling
rounding can change a raster value without changing any document behavior. A
global perceptual-image score has the opposite problem: it can hide a small but
important change to text, a link target, clipping, or a security-relevant
boundary.

The Gecko differential harness therefore reports four outcomes:

- `EXACT`: every hard gate passes and every output pixel is identical.
- `EQUIVALENT`: every hard gate passes; the only raster differences satisfy an
  explicit fixture-authored media policy.
- `MATERIAL`: rendering completed, but a semantic, geometric, or untolerated
  raster difference remains.
- `UNSAFE`: rendering did not complete safely, or the returned worker trace
  violates its bounded-output contract.

`EXACT` and `EQUIVALENT` pass the ordinary conformance policy. Strict mode only
accepts `EXACT`.

## Hard gates

Each fixture's original bytes are independently supplied to pinned Gecko and
Parr Mail. An equivalent result still requires all of the following:

1. The canonical DOM node kinds, text, attributes, parent links and child
   ordering are identical.
2. The viewport width, rounded document scroll height, and every comparable
   emitted element box are identical. Box geometry uses 1/60 CSS-pixel
   application units; screenshot dimensions independently enforce the requested
   viewport height.
3. Canonical painted DOM-text line-coverage rectangles are identical in
   application units. This catches changed wrapping, baselines, line counts and
   text extents without treating shaping-run splits, generated markers,
   nonpainted text or unclipped ellipsis ranges as observable differences.
4. Nonzero actionable link targets and link rectangles are identical. A visual
   tolerance can never excuse a changed or enlarged click target.
5. The renderer's returned trace satisfies its declared source, node,
   primitive, glyph and work budgets; link metadata must be owned by the
   corresponding DOM anchor and contain bounded rectangles.
6. Screenshot dimensions and alpha are identical. Every pixel outside an
   explicitly annotated media rectangle is identical.

The output-contract check is defense in depth for the untrusted render worker.
It is not a proof of renderer memory safety, sandbox enforcement, or bounded
execution inside Gecko.

## Raster-media equivalence

A fixture may identify one or more non-overlapping rectangles that contain only
authored raster media. The rectangles come from the fixture, never from
Parr Mail's boxes or from the observed difference image. Each annotation states a
reason and separate limits for:

- flat image pixels;
- image-edge pixels;
- mean RGB error over the entire rectangle.

The edge mask is derived only from Gecko's reference image using the declared
contrast threshold and dilation radius. This allows narrowly bounded sampling
or compositing precision at actual image edges without allowing Parr Mail to
choose where the permissive pixels are. Alpha remains exact inside the region.
A missing, shifted, mirrored, clipped, overpainted, or materially recolored
image must still fail.

Whole-page SSIM, pixel-count percentages, and tolerances inferred from a
current failure are not conformance criteria. They are useful diagnostic
measurements but are too easy to satisfy while changing short text or a small
link affordance.

## Fuzzing and promotion

Generated fuzz cases have no implicit raster allowance, so differential fuzzing
remains exact by default. A stable, reviewed difference may be promoted to a
named fixture only when its media rectangle and rationale can be specified
independently. The original strict diff remains in the report, and
`--strict-images` restores the pixel-identity gate.

This contract classifies the cases we test; it does not establish complete HTML
or CSS conformance. Missing element boxes remain outside element-box probe
coverage, the grammar is bounded, and the pinned fonts, Firefox build, software
rasterizer, viewport and platform are part of the oracle environment.
