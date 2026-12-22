"use node";

import { v } from "convex/values";
import { internalAction } from "./_generated/server";
import sanitizeHtml from "sanitize-html";

// SVG is accepted as a product image, but only as an inert drawing. An
// allow-list sanitiser (sanitize-html) keeps the presentation elements and
// attributes that draw the picture and drops everything else — so <script>,
// <foreignObject>, <style>/style=, and every on* event handler are removed by
// default, because they are simply not on the list. References (href and url())
// may only point inside the same document, so the picture cannot load anything. Tag and
// attribute casing is preserved so camel-cased SVG names (viewBox,
// linearGradient, …) still render.
const SVG_TAGS = [
  "svg", "g", "defs", "symbol", "use", "title", "desc", "metadata",
  "path", "rect", "circle", "ellipse", "line", "polyline", "polygon",
  "text", "tspan", "textPath",
  "linearGradient", "radialGradient", "stop",
  "clipPath", "mask", "pattern", "marker",
  "filter", "feGaussianBlur", "feOffset", "feBlend", "feMerge", "feMergeNode",
  "feFlood", "feComposite", "feColorMatrix",
];
const SVG_ATTRS = [
  "xmlns", "xmlns:xlink", "version", "viewBox", "preserveAspectRatio",
  "width", "height", "x", "y", "dx", "dy", "cx", "cy", "r", "rx", "ry",
  "x1", "y1", "x2", "y2", "d", "points", "transform", "gradientUnits",
  "gradientTransform", "offset", "spreadMethod", "clipPathUnits",
  "maskUnits", "maskContentUnits", "patternUnits", "patternContentUnits",
  "markerWidth", "markerHeight", "refX", "refY", "orient",
  "fill", "fill-opacity", "fill-rule", "stroke", "stroke-width",
  "stroke-linecap", "stroke-linejoin", "stroke-dasharray", "stroke-dashoffset",
  "stroke-opacity", "stroke-miterlimit", "opacity", "color",
  "font-size", "font-family", "font-weight", "font-style", "text-anchor",
  "dominant-baseline", "letter-spacing", "class", "id",
  "clip-path", "mask", "filter", "stop-color", "stop-opacity",
  "href", "xlink:href",
];

/** Keep href/xlink:href only as "#id", and drop any attribute with a non-local url(). */
function localRefsOnly(attribs: Record<string, string>): Record<string, string> {
  return Object.fromEntries(
    Object.entries(attribs).filter(([name, value]) => {
      if (name === "href" || name === "xlink:href") return /^#[\w-]+$/.test(value.trim());
      return !/url\(/i.test(value) || /^url\(\s*#[\w-]+\s*\)$/i.test(value.trim());
    }),
  );
}

// scorecard:start products-svg-sanitize
/**
 * Sanitise an uploaded SVG into an inert image, then re-store it.
 *
 * Returns the storageId of the cleaned blob, or null when the upload is not a
 * usable SVG (a non-SVG file, or markup whose <svg> root did not survive). The
 * original upload is deleted either way, so only sanitised bytes are ever
 * served. Runs in the Node runtime (sanitize-html is a Node library).
 */
export const sanitizeSvgUpload = internalAction({
  args: { storageId: v.id("_storage") },
  handler: async (ctx, { storageId }): Promise<string | null> => {
    const blob = await ctx.storage.get(storageId);
    if (!blob) return null;
    const raw = await blob.text();
    const clean = sanitizeHtml(raw, {
      allowedTags: SVG_TAGS,
      allowedAttributes: { "*": SVG_ATTRS },
      // No URL scheme is allowed: a reference may only be a same-document "#id".
      allowedSchemes: [],
      allowProtocolRelative: false,
      transformTags: { "*": (tagName, attribs) => ({ tagName, attribs: localRefsOnly(attribs) }) },
      // Preserve SVG's camel-cased tag and attribute names so the picture still
      // renders; the allow-list is the safety boundary, not the casing.
      parser: { lowerCaseTags: false, lowerCaseAttributeNames: false },
    });
    // Fail closed unless an <svg> root survived.
    if (!/<svg[\s>]/i.test(clean)) {
      await ctx.storage.delete(storageId);
      return null;
    }
    const cleanId = await ctx.storage.store(new Blob([clean], { type: "image/svg+xml" }));
    await ctx.storage.delete(storageId);
    return cleanId;
  },
});
// scorecard:end products-svg-sanitize
