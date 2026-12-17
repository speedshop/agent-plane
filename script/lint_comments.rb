#!/usr/bin/env ruby
# frozen_string_literal: true

require "ripper"
require "set"

SKIP_EXTENSIONS = Set.new(%w[
  .md .json .lock .sum .mod .txt .png .svg .ico .jpg .jpeg .gif .webp .woff .woff2 .pdf .bin .tar .gz .zip
]).freeze

SKIP_BASENAMES = Set.new(%w[
  LICENSE APPROVED_CONTRIBUTORS MAINTAINERS .gitignore .dockerignore .gitleaksignore
]).freeze

BANNED_SUPPRESSION_RE = /\b(?:eslint-disable|@ts-ignore|@ts-expect-error|rubocop:disable|shellcheck\s+disable|nolint|noqa)\b|type:\s*ignore\b/i
BANNER_RE = /[=\-*#]{5,}/
KEEP_CONTENT_RE = /
  \bSPDX-License-Identifier\b
  |\bCopyright\b
  |\bprettier-ignore\b
  |\bSAFETY:
  |\b(?:EXTERNAL|PLATFORM|PROTOCOL|VENDOR|UPSTREAM):\s*\S
  |https?:\/\/\S+
  |\bRFC\s+\d+\b
  |\bsee\s+#\d+\b
/x

RUBY_MAGIC_RE = /\A#\s*(?:frozen_string_literal|encoding|coding|warn_indent|shareable_constant_value)\s*:/i
GHA_SHA_PIN_RE = /uses:\s+\S+@[0-9a-f]{40}\s+#\s*v\d/

def tracked_files
  `git ls-files`.lines(chomp: true).select { |f| File.file?(f) }
end

def language_for(path)
  base = File.basename(path)
  return nil if SKIP_BASENAMES.include?(base)
  return :ruby if %w[Gemfile Rakefile].include?(base)

  ext = File.extname(path).downcase
  return nil if SKIP_EXTENSIONS.include?(ext)

  case ext
  when ".rb", ".ru", ".rake" then :ruby
  when ".rs" then :rust
  when ".go" then :go
  when ".mjs", ".js", ".cjs", ".ts", ".tsx", ".jsx" then :js
  when ".py", ".star" then :hash
  when ".yml", ".yaml" then :yaml
  when ".toml", ".hcl", ".tf", ".sh", ".bash", ".zsh" then :hash
  when ""
    first = File.open(path, "r", &:gets).to_s
    return nil unless first.start_with?("#!")
    return :js if first.include?("node")
    return :ruby if first.include?("ruby")
    :hash
  else
    nil
  end
end

def check_comment_text(path, lineno, text, errors)
  if text.match?(BANNED_SUPPRESSION_RE)
    errors << "#{path}:#{lineno}: banned lint/type suppression comment (#{text.strip})"
    return true
  end
  if text.match?(BANNER_RE)
    errors << "#{path}:#{lineno}: banner/divider comment is forbidden (#{text.strip})"
    return true
  end
  false
end

def allowed_comment?(text)
  text.match?(KEEP_CONTENT_RE)
end

def check_ruby(path, source, errors)
  tokens = Ripper.lex(source)
  return unless tokens

  comment_lines = {}
  tokens.each do |(lineno, _col), type, text, _state|
    next unless type == :on_comment
    next if lineno == 1 && text.start_with?("#!")
    next if lineno <= 3 && text.match?(RUBY_MAGIC_RE)
    comment_lines[lineno] = text.chomp
  end

  group_consecutive(comment_lines).each do |start_line, combined|
    next if check_comment_text(path, start_line, combined, errors)
    next if allowed_comment?(combined)

    errors << "#{path}:#{start_line}: unauthorized comment (#{first_line_preview(combined)})"
  end
end

def group_consecutive(line_map)
  groups = []
  line_map.keys.sort.each do |ln|
    if groups.any? && groups.last[2] + 1 == ln
      groups.last[1] << "\n" << line_map[ln]
      groups.last[2] = ln
    else
      groups << [ln, line_map[ln].dup, ln]
    end
  end
  groups.map { |s, text, _e| [s, text] }
end

def first_line_preview(text)
  line = text.lines.first.to_s.strip
  line.length > 80 ? "#{line[0, 77]}..." : line
end

def extract_c_style_comments(source, lang)
  comments = []
  i = 0
  n = source.length
  line = 1
  in_str = nil
  raw_hashes = nil

  while i < n
    ch = source[i]
    if in_str
      if in_str == :raw
        if ch == '"'
          closing = '"' + ("#" * raw_hashes)
          if source[i, closing.length] == closing
            i += closing.length
            in_str = nil
            raw_hashes = nil
            next
          end
        end
      elsif ch == "\\" && !(lang == :go && in_str == "`")
        line += 1 if source[i + 1] == "\n"
        i += 2
        next
      elsif ch == in_str
        in_str = nil
      end
      line += 1 if ch == "\n"
      i += 1
      next
    end

    if lang == :rust && ch == "r" && (i == 0 || !source[i - 1].match?(/[A-Za-z0-9_]/))
      j = i + 1
      j += 1 while j < n && source[j] == "#"
      if j < n && source[j] == '"' && j > i + 1
        in_str = :raw
        raw_hashes = j - i - 1
        i = j + 1
        next
      end
    end

    if ch == '"' || ch == "`"
      in_str = ch
      i += 1
      next
    end

    if ch == "'"
      if lang == :js
        in_str = "'"
        i += 1
        next
      elsif source[i + 1] == "\\"
        j = i + 2
        j += 1 while j < n && source[j] != "'" && source[j] != "\n"
        i = (j < n && source[j] == "'") ? j + 1 : i + 2
        next
      elsif source[i + 2] == "'"
        i += 3
        next
      end
    end

    if ch == "/" && source[i + 1] == "/"
      start_line = line
      j = source.index("\n", i) || n
      comments << { kind: :line, start_line: start_line, end_line: start_line, text: source[i...j] }
      i = j
      next
    end

    if ch == "/" && source[i + 1] == "*"
      start_line = line
      j = source.index("*/", i + 2)
      j = j ? j + 2 : n
      text = source[i...j]
      end_line = start_line + text.count("\n")
      comments << { kind: :block, start_line: start_line, end_line: end_line, text: text }
      line = end_line
      i = j
      next
    end

    if lang == :js && ch == "/"
      prev = source[0...i].rstrip[-1]
      if prev.nil? || "([,=:!&|?{};\n".include?(prev) || source[0...i].match?(/\b(?:return|typeof|case|in|of|throw)\s*\z/)
        j = i + 1
        in_class = false
        while j < n && source[j] != "\n"
          if source[j] == "\\"
            j += 2
            next
          elsif source[j] == "["
            in_class = true
          elsif source[j] == "]"
            in_class = false
          elsif source[j] == "/" && !in_class
            j += 1
            break
          end
          j += 1
        end
        i = j
        next
      end
    end

    line += 1 if ch == "\n"
    i += 1
  end

  comments
end

def next_non_blank_line(lines, after_line)
  idx = after_line
  bracket_depth = 0
  while idx < lines.length
    s = lines[idx].strip
    stripped = s.gsub(/"(?:\\.|[^"\\])*"/, "")
    if bracket_depth > 0
      bracket_depth += stripped.count("[") - stripped.count("]")
      idx += 1
      next
    end
    if s.empty? || s.start_with?("@")
      idx += 1
      next
    end
    if s.start_with?("#[")
      bracket_depth = stripped.count("[") - stripped.count("]")
      idx += 1
      next
    end
    return s
  end
  ""
end

def check_rust(path, source, errors)
  lines = source.lines(chomp: true)
  raw_comments = extract_c_style_comments(source, :rust)

  grouped = []
  raw_comments.each do |c|
    is_doc = c[:kind] == :line && (c[:text].start_with?("///") || c[:text].start_with?("//!"))
    if c[:kind] == :line && grouped.any? && grouped.last[:kind] == :line &&
        grouped.last[:is_doc] == is_doc && grouped.last[:end_line] + 1 == c[:start_line]
      grouped.last[:text] << "\n" << c[:text]
      grouped.last[:end_line] = c[:end_line]
    else
      grouped << c.merge(is_doc: is_doc)
    end
  end

  grouped.each do |c|
    next if check_comment_text(path, c[:start_line], c[:text], errors)
    next if allowed_comment?(c[:text])

    if c[:is_doc]
      next if c[:text].start_with?("//!")
      next_line = next_non_blank_line(lines, c[:end_line])
      next if next_line.start_with?("pub ") || next_line.match?(/\A[A-Z][A-Za-z0-9_]*[\s({,]/) || next_line.match?(/\A[a-z_][a-z0-9_]*\s*:/)
    end

    errors << "#{path}:#{c[:start_line]}: unauthorized comment (#{first_line_preview(c[:text])})"
  end
end

def check_go(path, source, errors)
  lines = source.lines(chomp: true)
  raw_comments = extract_c_style_comments(source, :go)

  grouped = []
  raw_comments.each do |c|
    if c[:kind] == :line && grouped.any? && grouped.last[:kind] == :line && grouped.last[:end_line] + 1 == c[:start_line]
      grouped.last[:text] << "\n" << c[:text]
      grouped.last[:end_line] = c[:end_line]
    else
      grouped << c
    end
  end

  grouped.each do |c|
    next if check_comment_text(path, c[:start_line], c[:text], errors)
    next if allowed_comment?(c[:text])

    if c[:kind] == :line
      next_line = next_non_blank_line(lines, c[:end_line])
      if next_line.start_with?("package ") && c[:text].match?(/\A\/\/\s*Package\s+/)
        next
      end
      if next_line =~ /\A(?:func\s+(?:\([^)]+\)\s+)?|type\s+|const\s+|var\s+)([A-Z][A-Za-z0-9_]*)\b/
        sym = Regexp.last_match(1)
        next if c[:text].match?(/\A\/\/\s*#{Regexp.escape(sym)}\b/)
      end
      if next_line =~ /\A(?:const|var)\s*\(/ && c[:text].match?(/\A\/\/\s*[A-Z][A-Za-z0-9_]*\b/)
        next
      end
      if next_line =~ /\A([A-Z][A-Za-z0-9_]*)\s*(?:=|\s+[A-Za-z*\[])/
        sym = Regexp.last_match(1)
        next if c[:text].match?(/\A\/\/\s*#{Regexp.escape(sym)}\b/)
      end
    end

    errors << "#{path}:#{c[:start_line]}: unauthorized comment (#{first_line_preview(c[:text])})"
  end
end

def check_js(path, source, errors)
  lines = source.lines(chomp: true)
  raw_comments = extract_c_style_comments(source, :js)

  grouped = []
  raw_comments.each do |c|
    if c[:kind] == :line && grouped.any? && grouped.last[:kind] == :line && grouped.last[:end_line] + 1 == c[:start_line]
      grouped.last[:text] << "\n" << c[:text]
      grouped.last[:end_line] = c[:end_line]
    else
      grouped << c
    end
  end

  grouped.each do |c|
    next if check_comment_text(path, c[:start_line], c[:text], errors)
    next if allowed_comment?(c[:text])

    if c[:kind] == :block && c[:text].start_with?("/**")
      next_line = next_non_blank_line(lines, c[:end_line])
      next if next_line.start_with?("export ")
    end

    errors << "#{path}:#{c[:start_line]}: unauthorized comment (#{first_line_preview(c[:text])})"
  end
end

def check_hash_lines(path, source, is_yaml, errors)
  lines = source.lines(chomp: true)
  comment_lines = {}
  in_yaml_block_indent = nil

  lines.each_with_index do |line, idx|
    lineno = idx + 1
    next if lineno == 1 && line.start_with?("#!")

    if is_yaml
      indent = line[/\A */].length
      if in_yaml_block_indent
        if line.strip.empty? || indent > in_yaml_block_indent
          next
        else
          in_yaml_block_indent = nil
        end
      end
      if line.match?(/:\s*[|>][+-]?\d*\s*\z/)
        in_yaml_block_indent = indent
        next
      end
      next if line.match?(GHA_SHA_PIN_RE)
    end

    stripped = line.lstrip
    if stripped.start_with?("#")
      comment_lines[lineno] = stripped
    end
  end

  group_consecutive(comment_lines).each do |start_line, combined|
    next if check_comment_text(path, start_line, combined, errors)
    next if allowed_comment?(combined)

    errors << "#{path}:#{start_line}: unauthorized comment (#{first_line_preview(combined)})"
  end
end

errors = []

tracked_files.each do |path|
  lang = language_for(path)
  next unless lang

  source = File.read(path)
  case lang
  when :ruby then check_ruby(path, source, errors)
  when :rust then check_rust(path, source, errors)
  when :go then check_go(path, source, errors)
  when :js then check_js(path, source, errors)
  when :yaml then check_hash_lines(path, source, true, errors)
  when :hash then check_hash_lines(path, source, false, errors)
  end
end

if errors.any?
  warn "Comment linter failed (#{errors.size} violation#{'s' unless errors.size == 1}):"
  errors.each { |e| warn "  - #{e}" }
  warn "\nOnly public API docs, legal headers, Rust // SAFETY:, prettier-ignore, issue/RFC links, or EXTERNAL:/PLATFORM:/PROTOCOL:/VENDOR: constraints are allowed."
  exit 1
end

puts "Comment linter passed."
