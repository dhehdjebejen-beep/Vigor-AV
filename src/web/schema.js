(() => {
  'use strict';
  // Implements the JSON Schema keywords used by the bundled response schema.
  // Stop at the first error: an invalid evidence array must not allocate one
  // diagnostic per item. Successful validation walks evidence without copying it.
  function validate(value, schema, rootSchema = schema) {
    const references = new Map(), patterns = new Map();
    // Keep a stack of borrowed property names and numeric indexes while walking
    // valid data. Formatting a path at every node creates a large amount of
    // throwaway strings for reports with many files; materialize one only when
    // the first validation error is found.
    const formatPath = path => {
      let text = '$';
      for (const part of path) {
        if (typeof part === 'number') text += `[${part}]`;
        else text += `.${part.length > 80 ? `${part.slice(0, 80)}…` : part}`;
      }
      return text;
    };
    let diagnostic = null;
    const fail = (path, message, explain) => {
      if (explain && diagnostic === null) diagnostic = `${formatPath(path)}: ${message}`;
      return false;
    };
    function resolve(reference) {
      if (references.has(reference)) return references.get(reference);
      if (typeof reference !== 'string' || !reference.startsWith('#/')) return undefined;
      let target = rootSchema;
      for (const part of reference.slice(2).split('/')) {
        const key = part.replace(/~1/g, '/').replace(/~0/g, '~');
        if (!target || !Object.hasOwn(target, key)) return undefined;
        target = target[key];
      }
      references.set(reference, target);
      return target;
    }
    const isType = (candidate, type) => {
      switch (type) {
        case 'null': return candidate === null;
        case 'array': return Array.isArray(candidate);
        case 'object': return candidate !== null && typeof candidate === 'object' && !Array.isArray(candidate);
        case 'integer': return typeof candidate === 'number' && Number.isInteger(candidate);
        case 'number': return typeof candidate === 'number' && Number.isFinite(candidate);
        case 'string': case 'boolean': return typeof candidate === type;
        default: return false;
      }
    };
    function visit(candidate, rule, path, depth, explain = true) {
      if (rule === true) return true;
      if (rule === false) return fail(path, 'value is forbidden', explain);
      if (!rule || typeof rule !== 'object') return fail(path, 'invalid schema', explain);
      if (depth > 64) return fail(path, 'schema nesting limit exceeded', explain);
      if (Object.hasOwn(rule, '$ref')) {
        const target = resolve(rule.$ref);
        if (target === undefined) return fail(path, 'unresolved schema reference', explain);
        if (!visit(candidate, target, path, depth + 1, explain)) return false;
      }
      if (Array.isArray(rule.allOf)) {
        for (const constraint of rule.allOf) {
          if (!visit(candidate, constraint, path, depth + 1, explain)) return false;
        }
      }
      if (Array.isArray(rule.oneOf)) {
        let matches = 0;
        for (const alternative of rule.oneOf) {
          // A failed alternative is expected while evaluating oneOf. Suppress
          // its diagnostic and report one bounded error at the union path only
          // if the candidate matches zero or multiple alternatives.
          if (visit(candidate, alternative, path, depth + 1, false)) matches++;
          if (matches > 1) break;
        }
        if (matches !== 1) return fail(path, 'expected exactly one schema variant', explain);
      }
      if (Object.hasOwn(rule, 'const') && candidate !== rule.const) return fail(path, 'unexpected value', explain);
      if (Array.isArray(rule.enum) && !rule.enum.includes(candidate)) return fail(path, 'unexpected value', explain);
      if (rule.type) {
        const matches = Array.isArray(rule.type) ? rule.type.some(type => isType(candidate, type)) : isType(candidate, rule.type);
        if (!matches) return fail(path, 'invalid type', explain);
      }
      if (typeof candidate === 'number') {
        if (Number.isFinite(rule.minimum) && candidate < rule.minimum) return fail(path, 'below minimum', explain);
        if (Number.isFinite(rule.maximum) && candidate > rule.maximum) return fail(path, 'above maximum', explain);
      }
      if (typeof candidate === 'string') {
        if (rule.minLength !== undefined || rule.maxLength !== undefined) {
          let length = 0;
          for (const ch of candidate) {
            length++;
            if (rule.maxLength !== undefined && length > rule.maxLength) return fail(path, 'too long', explain);
          }
          if (rule.minLength !== undefined && length < rule.minLength) return fail(path, 'too short', explain);
        }
        if (rule.pattern) {
          if (!patterns.has(rule.pattern)) patterns.set(rule.pattern, new RegExp(rule.pattern, 'u'));
          if (!patterns.get(rule.pattern).test(candidate)) return fail(path, 'invalid format', explain);
        }
      }
      if (Array.isArray(candidate)) {
        if (rule.minItems !== undefined && candidate.length < rule.minItems) return fail(path, 'too few items', explain);
        if (rule.maxItems !== undefined && candidate.length > rule.maxItems) return fail(path, 'too many items', explain);
        const prefix = Array.isArray(rule.prefixItems) ? rule.prefixItems.length : 0;
        if (rule.items === false && candidate.length > prefix) return fail(path, 'unexpected items', explain);
        for (let index = 0; index < candidate.length; index++) {
          const itemRule = index < prefix ? rule.prefixItems[index] : rule.items;
          if (itemRule !== undefined) {
            path.push(index);
            const valid = visit(candidate[index], itemRule, path, depth + 1, explain);
            path.pop();
            if (!valid) return false;
          }
        }
      }
      if (isType(candidate, 'object')) {
        if (Array.isArray(rule.required)) {
          for (const key of rule.required) {
            if (!Object.hasOwn(candidate, key)) {
              path.push(key);
              fail(path, 'required property missing', explain);
              path.pop();
              return false;
            }
          }
        }
        for (const key in candidate) {
          if (!Object.hasOwn(candidate, key)) continue;
          const known = rule.properties && Object.hasOwn(rule.properties, key);
          if (!known && rule.additionalProperties === false) {
            path.push(key);
            fail(path, 'unexpected property', explain);
            path.pop();
            return false;
          }
          const propertyRule = known ? rule.properties[key] : rule.additionalProperties;
          if (propertyRule !== undefined) {
            path.push(key);
            const valid = visit(candidate[key], propertyRule, path, depth + 1, explain);
            path.pop();
            if (!valid) return false;
          }
        }
      }
      return true;
    }
    const valid = visit(value, schema, [], 0);
    return { valid, errors: valid ? [] : [diagnostic || '$: invalid value'] };
  }
  const api = { validate };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else globalThis.VigorSchema = api;
})();
