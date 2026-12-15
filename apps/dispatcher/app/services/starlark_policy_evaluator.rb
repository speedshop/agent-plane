require "json"
require "open3"

# Hermetic, zero-I/O Starlark policy evaluator for static template guardrails
# (`check_template`) and runtime model filtering (`filter_models`).
#
# When an `ap` binary is configured via AP_BIN / BROKER_AP_BIN, delegates to
# `ap policy eval-starlark` over JSON stdin/stdout with an empty environment.
# Otherwise runs a pure-Ruby, zero-I/O, step-bounded AST interpreter that never
# uses Ruby eval/instance_eval/send or touches the filesystem, network, or ENV.
class StarlarkPolicyEvaluator
  MAX_STEPS = 200_000
  MAX_CALL_DEPTH = 64

  FORBIDDEN_IDENTIFIERS = %w[
    import __import__ load open exec eval compile getattr setattr delattr
    globals locals vars os sys io file subprocess socket http urllib sh
    system env
  ].freeze

  class Violation < StandardError
    attr_reader :rule, :template, :field

    def initialize(message, rule:, template:, field: nil)
      super(message)
      @rule = rule
      @template = template
      @field = field
    end
  end

  class SandboxError < StandardError; end

  def self.check_template(rules:, template:, routes: {})
    return {"ok" => true, "violations" => []} if rules.nil? || rules.empty?

    if (bin = configured_ap_binary)
      return eval_via_ap(bin, {
        "mode" => "check_template",
        "rules" => normalize_rules(rules),
        "template" => template,
        "routes" => routes || {}
      })
    end

    evaluate_check_template_locally(normalize_rules(rules), template, routes || {})
  end

  def self.filter_models(rules:, models:, context: {}, routes: {})
    return {"ok" => true, "models" => Array(models)} if rules.nil? || rules.empty?

    if (bin = configured_ap_binary)
      return eval_via_ap(bin, {
        "mode" => "filter_models",
        "rules" => normalize_rules(rules),
        "models" => Array(models),
        "context" => context || {},
        "routes" => routes || {}
      })
    end

    evaluate_filter_models_locally(normalize_rules(rules), Array(models), context || {}, routes || {})
  end

  def self.configured_ap_binary
    candidate = ENV["BROKER_AP_BIN"] || ENV["AP_BIN"]
    return nil if candidate.nil? || candidate.strip.empty?
    return candidate if File.file?(candidate) && File.executable?(candidate)

    nil
  end

  def self.normalize_rules(rules)
    Array(rules).map do |r|
      {
        "name" => (r["name"] || r[:name]).to_s,
        "source" => (r["source"] || r[:source]).to_s
      }
    end
  end

  def self.eval_via_ap(bin, payload)
    stdout, stderr, status = Open3.capture3(
      {},
      bin,
      "policy",
      "eval-starlark",
      stdin_data: JSON.generate(payload),
      unsetenv_others: true
    )
    unless status.success?
      raise SandboxError, "ap policy eval-starlark failed: #{stderr.strip}"
    end
    JSON.parse(stdout)
  rescue JSON::ParserError => e
    raise SandboxError, "invalid JSON from ap policy eval-starlark: #{e.message}"
  end

  def self.evaluate_check_template_locally(rules, template, routes)
    tpl_name = (template.is_a?(Hash) && template["name"]) ? template["name"].to_s : "<unnamed>"
    violations = []

    rules.each do |rule|
      name = rule["name"]
      source = rule["source"]
      begin
        interp = Interpreter.new(source)
        result = interp.call_check_template(deep_copy(template), deep_copy(routes))
        if result
          violations << {
            "rule" => name,
            "template" => tpl_name,
            "message" => result[:message],
            "field" => result[:field]
          }.compact
        end
      rescue Interpreter::FailSignal => sig
        field = sig.field || extract_field_hint(sig.message)
        violations << {
          "rule" => name,
          "template" => tpl_name,
          "message" => sig.message,
          "field" => field
        }.compact
      rescue Interpreter::Error => e
        violations << {
          "rule" => name,
          "template" => tpl_name,
          "message" => e.message
        }
      end
    end

    {"ok" => violations.empty?, "violations" => violations}
  end

  def self.evaluate_filter_models_locally(rules, models, context, routes)
    current = deep_copy(models)
    rules.each do |rule|
      name = rule["name"]
      source = rule["source"]
      begin
        interp = Interpreter.new(source)
        current = interp.call_filter_models(current, deep_copy(context), deep_copy(routes))
      rescue Interpreter::FailSignal => sig
        return {"ok" => false, "error" => "rule #{name}: #{sig.message}"}
      rescue Interpreter::Error => e
        return {"ok" => false, "error" => "rule #{name}: #{e.message}"}
      end
    end
    {"ok" => true, "models" => current}
  end

  def self.extract_field_hint(message)
    message.to_s.split(/[\s,;:"'()\[\]]+/).find do |tok|
      (tok.start_with?("grants.", "inference.", "sandbox.")) &&
        tok.length > 8 &&
        /\A[A-Za-z0-9._-]+\z/.match?(tok)
    end
  end

  def self.deep_copy(obj)
    case obj
    when Hash
      obj.each_with_object({}) { |(k, v), acc| acc[k.to_s] = deep_copy(v) }
    when Array
      obj.map { |v| deep_copy(v) }
    when String
      obj.dup
    else
      obj
    end
  end

  # ---------------------------------------------------------------------------
  # Pure-Ruby, hermetic, zero-I/O Starlark AST interpreter
  # ---------------------------------------------------------------------------
  class Interpreter
    class Error < StandardError; end

    class FailSignal < StandardError
      attr_reader :field

      def initialize(message, field: nil)
        super(message)
        @field = field
      end
    end

    class ReturnSignal < StandardError
      attr_reader :value

      def initialize(value)
        super("")
        @value = value
      end
    end

    class BreakSignal < StandardError; end
    class ContinueSignal < StandardError; end

    Token = Data.define(:type, :value, :line)

    KEYWORDS = %w[
      def return if elif else for in not and or pass break continue True False None
    ].freeze

    def initialize(source)
      @tokens = tokenize(source.to_s)
      @pos = 0
      @stmts = parse_module
      @globals = {}
      @functions = {}
      @steps = 0
      @depth = 0
      exec_module(@stmts)
    end

    def call_check_template(template, routes)
      func = @functions["check_template"]
      return nil unless func

      args = case func[:params].length
      when 0 then []
      when 1 then [template]
      else [template, routes]
      end

      res = call_user_func(func, args)
      return nil if res.nil? || res == true || (res.is_a?(String) && res.empty?)
      if res.is_a?(String)
        return {message: res, field: StarlarkPolicyEvaluator.extract_field_hint(res)}
      end
      if res == false
        return {message: "check_template returned False", field: nil}
      end
      {message: "check_template returned unexpected value: #{format_val(res)}", field: nil}
    end

    def call_filter_models(models, context, routes)
      func = @functions["filter_models"]
      return models unless func

      args = case func[:params].length
      when 0 then []
      when 1 then [models]
      when 2 then [models, context]
      else [models, context, routes]
      end

      res = call_user_func(func, args)
      raise Error, "filter_models must return a list" unless res.is_a?(Array)

      res
    end

    private

    # --- Tokenizer ---
    def tokenize(source)
      tokens = []
      indent_stack = [0]
      paren_depth = 0

      source.split("\n", -1).each_with_index do |raw_line, idx|
        line_no = idx + 1
        line = raw_line.delete_suffix("\r")
        pos = 0
        len = line.length

        if paren_depth == 0
          indent = 0
          while pos < len
            c = line[pos]
            if c == " "
              indent += 1
              pos += 1
            elsif c == "\t"
              indent += 4
              pos += 1
            else
              break
            end
          end
          next if pos >= len || line[pos] == "#"

          if indent > indent_stack.last
            indent_stack.push(indent)
            tokens << Token.new(:indent, nil, line_no)
          elsif indent < indent_stack.last
            while indent < indent_stack.last
              indent_stack.pop
              tokens << Token.new(:dedent, nil, line_no)
            end
            raise Error, "line #{line_no}: inconsistent indentation" unless indent == indent_stack.last
          end
        end

        while pos < len
          ch = line[pos]
          case ch
          when " ", "\t"
            pos += 1
          when "#"
            break
          when "("
            paren_depth += 1
            tokens << Token.new(:lparen, "(", line_no)
            pos += 1
          when ")"
            paren_depth = [paren_depth - 1, 0].max
            tokens << Token.new(:rparen, ")", line_no)
            pos += 1
          when "["
            paren_depth += 1
            tokens << Token.new(:lbracket, "[", line_no)
            pos += 1
          when "]"
            paren_depth = [paren_depth - 1, 0].max
            tokens << Token.new(:rbracket, "]", line_no)
            pos += 1
          when "{"
            paren_depth += 1
            tokens << Token.new(:lbrace, "{", line_no)
            pos += 1
          when "}"
            paren_depth = [paren_depth - 1, 0].max
            tokens << Token.new(:rbrace, "}", line_no)
            pos += 1
          when ","
            tokens << Token.new(:comma, ",", line_no)
            pos += 1
          when ":"
            tokens << Token.new(:colon, ":", line_no)
            pos += 1
          when "."
            tokens << Token.new(:dot, ".", line_no)
            pos += 1
          when "+"
            if line[pos + 1] == "="
              tokens << Token.new(:plus_assign, "+=", line_no)
              pos += 2
            else
              tokens << Token.new(:plus, "+", line_no)
              pos += 1
            end
          when "-"
            tokens << Token.new(:minus, "-", line_no)
            pos += 1
          when "*"
            tokens << Token.new(:star, "*", line_no)
            pos += 1
          when "/"
            if line[pos + 1] == "/"
              tokens << Token.new(:floordiv, "//", line_no)
              pos += 2
            else
              tokens << Token.new(:slash, "/", line_no)
              pos += 1
            end
          when "%"
            tokens << Token.new(:percent, "%", line_no)
            pos += 1
          when "="
            if line[pos + 1] == "="
              tokens << Token.new(:eq, "==", line_no)
              pos += 2
            else
              tokens << Token.new(:assign, "=", line_no)
              pos += 1
            end
          when "!"
            if line[pos + 1] == "="
              tokens << Token.new(:ne, "!=", line_no)
              pos += 2
            else
              raise Error, "line #{line_no}: unexpected '!' (use 'not')"
            end
          when "<"
            if line[pos + 1] == "="
              tokens << Token.new(:le, "<=", line_no)
              pos += 2
            else
              tokens << Token.new(:lt, "<", line_no)
              pos += 1
            end
          when ">"
            if line[pos + 1] == "="
              tokens << Token.new(:ge, ">=", line_no)
              pos += 2
            else
              tokens << Token.new(:gt, ">", line_no)
              pos += 1
            end
          when '"', "'"
            quote = ch
            pos += 1
            buf = +""
            closed = false
            while pos < len
              c = line[pos]
              if c == "\\"
                pos += 1
                raise Error, "line #{line_no}: unterminated escape" if pos >= len
                esc = line[pos]
                buf << case esc
                when "n" then "\n"
                when "t" then "\t"
                when "r" then "\r"
                when "\\" then "\\"
                when "'" then "'"
                when '"' then '"'
                else "\\#{esc}"
                end
                pos += 1
              elsif c == quote
                pos += 1
                closed = true
                break
              else
                buf << c
                pos += 1
              end
            end
            raise Error, "line #{line_no}: unterminated string literal" unless closed
            tokens << Token.new(:str, buf, line_no)
          when "0".."9"
            start = pos
            is_float = false
            pos += 1 while pos < len && line[pos].between?("0", "9")
            if pos < len && line[pos] == "." && pos + 1 < len && line[pos + 1].between?("0", "9")
              is_float = true
              pos += 1
              pos += 1 while pos < len && line[pos].between?("0", "9")
            end
            raw = line[start...pos]
            tokens << (is_float ? Token.new(:float, raw.to_f, line_no) : Token.new(:int, raw.to_i, line_no))
          when "a".."z", "A".."Z", "_"
            start = pos
            pos += 1 while pos < len && /\A[A-Za-z0-9_]\z/.match?(line[pos])
            word = line[start...pos]
            if word == "import" || word == "load"
              raise Error, "line #{line_no}: '#{word}' is forbidden in hermetic Starlark sandbox"
            end
            if KEYWORDS.include?(word)
              tokens << Token.new(word.downcase.to_sym, word, line_no)
            else
              tokens << Token.new(:ident, word, line_no)
            end
          else
            raise Error, "line #{line_no}: unexpected character '#{ch}'"
          end
        end

        tokens << Token.new(:newline, nil, line_no) if paren_depth == 0
      end

      while indent_stack.length > 1
        indent_stack.pop
        tokens << Token.new(:dedent, nil, 0)
      end
      tokens << Token.new(:eof, nil, 0)
      tokens
    end

    # --- Parser ---
    def peek
      @tokens[@pos] || Token.new(:eof, nil, 0)
    end

    def advance
      tok = peek
      @pos += 1 if @pos < @tokens.length
      tok
    end

    def expect(type)
      tok = advance
      raise Error, "line #{tok.line}: expected #{type}, got #{tok.type}" unless tok.type == type
      tok
    end

    def skip_newlines
      advance while peek.type == :newline
    end

    def parse_module
      stmts = []
      skip_newlines
      until peek.type == :eof
        stmts << parse_stmt
        skip_newlines
      end
      stmts
    end

    def parse_block
      expect(:colon)
      if peek.type != :newline
        stmt = parse_simple_stmt
        skip_newlines
        return [stmt]
      end
      skip_newlines
      expect(:indent)
      stmts = []
      skip_newlines
      until peek.type == :dedent || peek.type == :eof
        stmts << parse_stmt
        skip_newlines
      end
      advance if peek.type == :dedent
      stmts
    end

    def parse_stmt
      case peek.type
      when :def then parse_def
      when :if then parse_if
      when :for then parse_for
      else
        stmt = parse_simple_stmt
        advance if peek.type == :newline
        stmt
      end
    end

    def parse_def
      expect(:def)
      name = expect(:ident).value
      expect(:lparen)
      params = []
      until peek.type == :rparen || peek.type == :eof
        pname = expect(:ident).value
        default = nil
        if peek.type == :assign
          advance
          default = parse_expr
        end
        params << [pname, default]
        if peek.type == :comma
          advance
        else
          break
        end
      end
      expect(:rparen)
      body = parse_block
      {type: :def, name: name, params: params, body: body}
    end

    def parse_if
      expect(:if)
      branches = [[parse_expr, parse_block]]
      skip_newlines
      while peek.type == :elif
        advance
        branches << [parse_expr, parse_block]
        skip_newlines
      end
      else_body = []
      if peek.type == :else
        advance
        else_body = parse_block
      end
      {type: :if, branches: branches, else_body: else_body}
    end

    def parse_for
      expect(:for)
      targets = parse_for_targets
      expect(:in)
      iter = parse_expr
      body = parse_block
      {type: :for, targets: targets, iter: iter, body: body}
    end

    def parse_for_targets
      targets = [expect(:ident).value]
      while peek.type == :comma
        advance
        targets << expect(:ident).value
      end
      targets
    end

    def parse_simple_stmt
      case peek.type
      when :pass
        advance
        {type: :pass}
      when :break
        advance
        {type: :break}
      when :continue
        advance
        {type: :continue}
      when :return
        advance
        if %i[newline dedent eof].include?(peek.type)
          {type: :return, value: nil}
        else
          {type: :return, value: parse_expr}
        end
      else
        expr = parse_expr
        if peek.type == :assign
          advance
          val = parse_expr
          if expr[:type] == :var
            {type: :assign, name: expr[:name], value: val}
          elsif expr[:type] == :index && expr[:object][:type] == :var
            {type: :index_assign, target: expr[:object][:name], index: expr[:index], value: val}
          else
            raise Error, "invalid assignment target"
          end
        elsif peek.type == :plus_assign
          advance
          val = parse_expr
          raise Error, "invalid += target" unless expr[:type] == :var
          {type: :plus_assign, name: expr[:name], value: val}
        else
          {type: :expr, expr: expr}
        end
      end
    end

    def parse_expr
      expr = parse_or
      if peek.type == :if
        advance
        cond = parse_or
        expect(:else)
        else_expr = parse_expr
        {type: :if_expr, then_expr: expr, cond: cond, else_expr: else_expr}
      else
        expr
      end
    end

    def parse_or
      left = parse_and
      while peek.type == :or
        advance
        left = {type: :binary, op: :or, left: left, right: parse_and}
      end
      left
    end

    def parse_and
      left = parse_not
      while peek.type == :and
        advance
        left = {type: :binary, op: :and, left: left, right: parse_not}
      end
      left
    end

    def parse_not
      if peek.type == :not
        advance
        {type: :unary, op: :not, expr: parse_not}
      else
        parse_comparison
      end
    end

    def parse_comparison
      left = parse_additive
      loop do
        op = case peek.type
        when :eq, :ne, :lt, :le, :gt, :ge, :in then peek.type
        when :not
          if @tokens[@pos + 1]&.type == :in
            advance
            :not_in
          else
            break
          end
        else
          break
        end
        advance
        left = {type: :binary, op: op, left: left, right: parse_additive}
      end
      left
    end

    def parse_additive
      left = parse_multiplicative
      while %i[plus minus].include?(peek.type)
        op = advance.type
        left = {type: :binary, op: op, left: left, right: parse_multiplicative}
      end
      left
    end

    def parse_multiplicative
      left = parse_unary
      while %i[star slash floordiv percent].include?(peek.type)
        op = advance.type
        left = {type: :binary, op: op, left: left, right: parse_unary}
      end
      left
    end

    def parse_unary
      if peek.type == :minus
        advance
        {type: :unary, op: :neg, expr: parse_unary}
      elsif peek.type == :plus
        advance
        parse_unary
      else
        parse_postfix
      end
    end

    def parse_postfix
      expr = parse_primary
      loop do
        case peek.type
        when :dot
          advance
          name = expect(:ident).value
          expr = {type: :attr, object: expr, name: name}
        when :lbracket
          advance
          if peek.type == :colon
            advance
            end_expr = (peek.type == :rbracket) ? nil : parse_expr
            expect(:rbracket)
            expr = {type: :slice, object: expr, start: nil, end: end_expr}
          else
            first = parse_expr
            if peek.type == :colon
              advance
              end_expr = (peek.type == :rbracket) ? nil : parse_expr
              expect(:rbracket)
              expr = {type: :slice, object: expr, start: first, end: end_expr}
            else
              expect(:rbracket)
              expr = {type: :index, object: expr, index: first}
            end
          end
        when :lparen
          advance
          args = []
          kwargs = {}
          until peek.type == :rparen || peek.type == :eof
            if peek.type == :ident && @tokens[@pos + 1]&.type == :assign
              kw = advance.value
              advance
              kwargs[kw] = parse_expr
            else
              args << parse_expr
            end
            if peek.type == :comma
              advance
            else
              break
            end
          end
          expect(:rparen)
          expr = {type: :call, callee: expr, args: args, kwargs: kwargs}
        else
          break
        end
      end
      expr
    end

    def parse_primary
      tok = advance
      case tok.type
      when :none then {type: :lit, value: nil}
      when :true then {type: :lit, value: true}
      when :false then {type: :lit, value: false}
      when :int, :float, :str then {type: :lit, value: tok.value}
      when :ident then {type: :var, name: tok.value}
      when :lparen
        if peek.type == :rparen
          advance
          return {type: :list, items: []}
        end
        first = parse_expr
        if peek.type == :comma
          items = [first]
          while peek.type == :comma
            advance
            break if peek.type == :rparen
            items << parse_expr
          end
          expect(:rparen)
          {type: :list, items: items}
        else
          expect(:rparen)
          first
        end
      when :lbracket
        if peek.type == :rbracket
          advance
          return {type: :list, items: []}
        end
        first = parse_expr
        if peek.type == :for
          advance
          targets = parse_for_targets
          expect(:in)
          iter = parse_or
          cond = nil
          if peek.type == :if
            advance
            cond = parse_expr
          end
          expect(:rbracket)
          {type: :list_comp, elem: first, targets: targets, iter: iter, cond: cond}
        else
          items = [first]
          while peek.type == :comma
            advance
            break if peek.type == :rbracket
            items << parse_expr
          end
          expect(:rbracket)
          {type: :list, items: items}
        end
      when :lbrace
        pairs = []
        until peek.type == :rbrace || peek.type == :eof
          k = parse_expr
          expect(:colon)
          v = parse_expr
          pairs << [k, v]
          if peek.type == :comma
            advance
          else
            break
          end
        end
        expect(:rbrace)
        {type: :dict, pairs: pairs}
      else
        raise Error, "line #{tok.line}: unexpected token #{tok.type}"
      end
    end

    # --- Evaluator ---
    def tick!
      @steps += 1
      raise Error, "Starlark execution exceeded step budget" if @steps > MAX_STEPS
    end

    def exec_module(stmts)
      locals = {}
      stmts.each do |stmt|
        if stmt[:type] == :def
          @functions[stmt[:name]] = stmt
        else
          exec_stmt(stmt, locals)
        end
      end
      @globals.merge!(locals)
    end

    def call_user_func(func, args)
      raise Error, "Starlark recursion depth exceeded" if @depth >= MAX_CALL_DEPTH
      @depth += 1
      locals = {}
      func[:params].each_with_index do |(pname, default_expr), idx|
        if idx < args.length
          locals[pname] = args[idx]
        elsif default_expr
          locals[pname] = eval_expr(default_expr, locals)
        else
          raise Error, "#{func[:name]}() missing required argument '#{pname}'"
        end
      end
      begin
        exec_block(func[:body], locals)
        nil
      rescue ReturnSignal => ret
        ret.value
      ensure
        @depth -= 1
      end
    end

    def exec_block(stmts, locals)
      stmts.each { |s| exec_stmt(s, locals) }
    end

    def exec_stmt(stmt, locals)
      tick!
      case stmt[:type]
      when :pass
        nil
      when :break
        raise BreakSignal
      when :continue
        raise ContinueSignal
      when :def
        @functions[stmt[:name]] = stmt
      when :return
        val = stmt[:value] ? eval_expr(stmt[:value], locals) : nil
        raise ReturnSignal.new(val)
      when :assign
        locals[stmt[:name]] = eval_expr(stmt[:value], locals)
      when :plus_assign
        name = stmt[:name]
        raise Error, "undefined variable '#{name}'" unless locals.key?(name) || @globals.key?(name)
        lhs = locals.key?(name) ? locals[name] : @globals[name]
        rhs = eval_expr(stmt[:value], locals)
        locals[name] = apply_binary(:plus, lhs, rhs)
      when :index_assign
        container = locals[stmt[:target]]
        idx = eval_expr(stmt[:index], locals)
        val = eval_expr(stmt[:value], locals)
        if container.is_a?(Hash) && idx.is_a?(String)
          container[idx] = val
        elsif container.is_a?(Array) && idx.is_a?(Integer)
          container[idx] = val
        else
          raise Error, "invalid index assignment"
        end
      when :expr
        expr = stmt[:expr]
        if expr[:type] == :call && expr[:callee][:type] == :attr &&
            expr[:callee][:object][:type] == :var &&
            %w[append extend].include?(expr[:callee][:name])
          var = locals[expr[:callee][:object][:name]]
          if var.is_a?(Array)
            eval_args = expr[:args].map { |a| eval_expr(a, locals) }
            if expr[:callee][:name] == "append" && eval_args.length == 1
              var << eval_args[0]
              return
            elsif expr[:callee][:name] == "extend" && eval_args.length == 1 && eval_args[0].is_a?(Array)
              var.concat(eval_args[0])
              return
            end
          end
        end
        eval_expr(expr, locals)
      when :if
        stmt[:branches].each do |cond, body|
          if truthy?(eval_expr(cond, locals))
            exec_block(body, locals)
            return
          end
        end
        exec_block(stmt[:else_body], locals)
      when :for
        items = eval_iterable(stmt[:iter], locals)
        items.each do |item|
          tick!
          bind_targets(stmt[:targets], item, locals)
          begin
            exec_block(stmt[:body], locals)
          rescue ContinueSignal
            next
          rescue BreakSignal
            break
          end
        end
      end
    end

    def eval_iterable(expr, locals)
      val = eval_expr(expr, locals)
      case val
      when Array then val
      when Hash then val.keys
      when String then val.chars
      else raise Error, "#{type_name(val)} is not iterable"
      end
    end

    def eval_expr(expr, locals)
      tick!
      case expr[:type]
      when :lit
        expr[:value]
      when :var
        name = expr[:name]
        return locals[name] if locals.key?(name)
        return @globals[name] if @globals.key?(name)
        if FORBIDDEN_IDENTIFIERS.include?(name)
          raise Error, "'#{name}' is forbidden in hermetic Starlark sandbox"
        end
        raise Error, "undefined identifier '#{name}'"
      when :list
        expr[:items].map { |i| eval_expr(i, locals) }
      when :list_comp
        out = []
        eval_iterable(expr[:iter], locals).each do |item|
          tick!
          comp_locals = locals.dup
          bind_targets(expr[:targets], item, comp_locals)
          next if expr[:cond] && !truthy?(eval_expr(expr[:cond], comp_locals))
          out << eval_expr(expr[:elem], comp_locals)
        end
        out
      when :dict
        map = {}
        expr[:pairs].each do |k_expr, v_expr|
          k = eval_expr(k_expr, locals)
          raise Error, "dict key must be string" unless k.is_a?(String)
          map[k] = eval_expr(v_expr, locals)
        end
        map
      when :unary
        v = eval_expr(expr[:expr], locals)
        if expr[:op] == :not
          !truthy?(v)
        else
          raise Error, "cannot negate #{type_name(v)}" unless v.is_a?(Numeric)
          -v
        end
      when :binary
        if expr[:op] == :and
          l = eval_expr(expr[:left], locals)
          return truthy?(l) ? eval_expr(expr[:right], locals) : l
        elsif expr[:op] == :or
          l = eval_expr(expr[:left], locals)
          return truthy?(l) ? l : eval_expr(expr[:right], locals)
        end
        l = eval_expr(expr[:left], locals)
        r = eval_expr(expr[:right], locals)
        apply_binary(expr[:op], l, r)
      when :if_expr
        if truthy?(eval_expr(expr[:cond], locals))
          eval_expr(expr[:then_expr], locals)
        else
          eval_expr(expr[:else_expr], locals)
        end
      when :index
        obj = eval_expr(expr[:object], locals)
        idx = eval_expr(expr[:index], locals)
        if obj.is_a?(Hash) && idx.is_a?(String)
          raise Error, "key #{idx.inspect} not found in dict" unless obj.key?(idx)
          obj[idx]
        elsif obj.is_a?(Array) && idx.is_a?(Integer)
          raise Error, "list index out of range" if idx >= obj.length || idx < -obj.length
          obj[idx]
        elsif obj.is_a?(String) && idx.is_a?(Integer)
          raise Error, "string index out of range" if idx >= obj.length || idx < -obj.length
          obj[idx]
        else
          raise Error, "cannot index #{type_name(obj)} with #{type_name(idx)}"
        end
      when :slice
        obj = eval_expr(expr[:object], locals)
        s = expr[:start] ? eval_expr(expr[:start], locals) : nil
        e = expr[:end] ? eval_expr(expr[:end], locals) : nil
        raise Error, "cannot slice #{type_name(obj)}" unless obj.is_a?(Array) || obj.is_a?(String)
        len = obj.length
        st = s.nil? ? 0 : (s < 0 ? [len + s, 0].max : [s, len].min)
        en = e.nil? ? len : (e < 0 ? [len + e, 0].max : [e, len].min)
        en < st ? (obj.is_a?(Array) ? [] : "") : obj[st...en]
      when :attr
        obj = eval_expr(expr[:object], locals)
        if obj.is_a?(Hash) && obj.key?(expr[:name])
          obj[expr[:name]]
        else
          raise Error, "#{type_name(obj)} has no attribute '#{expr[:name]}'"
        end
      when :call
        args = expr[:args].map { |a| eval_expr(a, locals) }
        kwargs = expr[:kwargs].transform_values { |v| eval_expr(v, locals) }
        callee = expr[:callee]
        if callee[:type] == :var
          call_function(callee[:name], args, kwargs)
        elsif callee[:type] == :attr
          obj = eval_expr(callee[:object], locals)
          call_method(obj, callee[:name], args, kwargs)
        else
          raise Error, "expression is not callable"
        end
      end
    end

    def apply_binary(op, l, r)
      case op
      when :eq then l == r
      when :ne then l != r
      when :lt then compare_values(l, r) < 0
      when :le then compare_values(l, r) <= 0
      when :gt then compare_values(l, r) > 0
      when :ge then compare_values(l, r) >= 0
      when :in then contains?(r, l)
      when :not_in then !contains?(r, l)
      when :plus
        if (l.is_a?(Numeric) && r.is_a?(Numeric)) || (l.is_a?(String) && r.is_a?(String)) || (l.is_a?(Array) && r.is_a?(Array))
          l + r
        else
          raise Error, "cannot add #{type_name(l)} and #{type_name(r)}"
        end
      when :minus
        raise Error, "cannot subtract #{type_name(l)} and #{type_name(r)}" unless l.is_a?(Numeric) && r.is_a?(Numeric)
        l - r
      when :star
        raise Error, "cannot multiply #{type_name(l)} and #{type_name(r)}" unless l.is_a?(Numeric) && r.is_a?(Numeric)
        l * r
      when :slash
        raise Error, "division by zero" if r == 0
        raise Error, "invalid operands for /" unless l.is_a?(Numeric) && r.is_a?(Numeric)
        l.to_f / r.to_f
      when :floordiv
        raise Error, "division by zero" if r == 0
        raise Error, "invalid operands for //" unless l.is_a?(Integer) && r.is_a?(Integer)
        l.div(r)
      when :percent
        raise Error, "modulo by zero" if r == 0
        raise Error, "invalid operands for %" unless l.is_a?(Integer) && r.is_a?(Integer)
        l % r
      end
    end

    def call_function(name, args, kwargs)
      if FORBIDDEN_IDENTIFIERS.include?(name)
        raise Error, "'#{name}' is forbidden in hermetic Starlark sandbox"
      end
      if @functions.key?(name)
        return call_user_func(@functions[name], args)
      end

      case name
      when "fail"
        field = kwargs["attr"] || kwargs["field"]
        msg = args.empty? ? "policy rule failed" : args.map { |a| format_val(a) }.join(" ")
        raise FailSignal.new(msg, field: field&.to_s)
      when "len"
        raise Error, "len() expects 1 argument" unless args.length == 1
        arg = args[0]
        raise Error, "len() not supported for #{type_name(arg)}" unless arg.is_a?(Array) || arg.is_a?(Hash) || arg.is_a?(String)
        arg.length
      when "any"
        raise Error, "any() expects a list" unless args.length == 1 && args[0].is_a?(Array)
        args[0].any? { |x| truthy?(x) }
      when "all"
        raise Error, "all() expects a list" unless args.length == 1 && args[0].is_a?(Array)
        args[0].all? { |x| truthy?(x) }
      when "sorted"
        arg = args[0]
        list = case arg
        when Array then arg.dup
        when Hash then arg.keys
        else raise Error, "sorted() expects a list or dict"
        end
        rev = truthy?(kwargs["reverse"])
        list.sort! { |a, b| rev ? compare_values(b, a) : compare_values(a, b) }
        list
      when "min", "max"
        items = (args.length == 1 && args[0].is_a?(Array)) ? args[0] : args
        raise Error, "#{name}() arg is empty" if items.empty?
        best = items[0]
        items[1..].each do |item|
          cmp = compare_values(item, best)
          best = item if (name == "max" && cmp > 0) || (name == "min" && cmp < 0)
        end
        best
      when "str"
        args.empty? ? "" : format_val(args[0])
      when "bool"
        args.empty? ? false : truthy?(args[0])
      when "int"
        case args[0]
        when Integer then args[0]
        when Float then args[0].to_i
        when true then 1
        when false then 0
        when String then Integer(args[0].strip, 10)
        else raise Error, "invalid argument to int()"
        end
      when "float"
        Float(args[0])
      when "list", "tuple", "set"
        case args[0]
        when nil then []
        when Array then args[0].dup
        when Hash then args[0].keys
        when String then args[0].chars
        else raise Error, "#{name}() cannot convert #{type_name(args[0])}"
        end
      when "dict"
        args.empty? ? {} : (args[0].is_a?(Hash) ? args[0].dup : raise(Error, "invalid argument to dict()"))
      when "type"
        raise Error, "type() expects 1 argument" unless args.length == 1
        type_name(args[0])
      when "range"
        start, stop, step = case args.length
        when 1 then [0, args[0], 1]
        when 2 then [args[0], args[1], 1]
        when 3 then [args[0], args[1], args[2]]
        else raise Error, "invalid arguments to range()"
        end
        raise Error, "range() step cannot be 0" if step == 0
        out = []
        cur = start
        while (step > 0 && cur < stop) || (step < 0 && cur > stop)
          raise Error, "range() too large" if out.length > 10_000
          out << cur
          cur += step
        end
        out
      when "enumerate"
        raise Error, "enumerate() expects a list" unless args.length == 1 && args[0].is_a?(Array)
        args[0].each_with_index.map { |v, i| [i, v] }
      else
        raise Error, "unknown function '#{name}'"
      end
    rescue ArgumentError => e
      raise Error, e.message
    end

    def call_method(obj, method, args, kwargs)
      case [obj.class, method]
      when [Hash, "get"]
        raise Error, "dict.get() expects string key" unless args[0].is_a?(String)
        default = args.length >= 2 ? args[1] : kwargs["default"]
        obj.key?(args[0]) ? obj[args[0]] : default
      when [Hash, "keys"]
        obj.keys
      when [Hash, "values"]
        obj.values
      when [Hash, "items"]
        obj.map { |k, v| [k, v] }
      when [String, "startswith"]
        raise Error, "startswith() expects a string" unless args[0].is_a?(String)
        obj.start_with?(args[0])
      when [String, "endswith"]
        raise Error, "endswith() expects a string" unless args[0].is_a?(String)
        obj.end_with?(args[0])
      when [String, "lower"]
        obj.downcase
      when [String, "upper"]
        obj.upcase
      when [String, "strip"]
        obj.strip
      when [String, "split"]
        args.empty? ? obj.split : obj.split(args[0].to_s, -1)
      when [String, "replace"]
        raise Error, "replace() expects (old, new)" unless args[0].is_a?(String) && args[1].is_a?(String)
        obj.gsub(args[0], args[1])
      when [String, "join"]
        raise Error, "join() expects a list" unless args[0].is_a?(Array)
        args[0].map { |v| format_val(v) }.join(obj)
      when [String, "format"]
        out = obj.dup
        kwargs.each { |k, v| out = out.gsub("{#{k}}", format_val(v)) }
        args.each_with_index do |v, idx|
          token = "{#{idx}}"
          if out.include?(token)
            out = out.gsub(token, format_val(v))
          else
            out = out.sub("{}", format_val(v))
          end
        end
        out
      when [Array, "count"]
        raise Error, "count() expects 1 argument" unless args.length == 1
        obj.count(args[0])
      else
        raise Error, "#{type_name(obj)} has no method '#{method}'"
      end
    end

    def bind_targets(targets, item, locals)
      if targets.length == 1
        locals[targets[0]] = item
      elsif item.is_a?(Array) && item.length == targets.length
        targets.zip(item).each { |t, v| locals[t] = v }
      else
        raise Error, "cannot unpack loop value into target variables"
      end
    end

    def contains?(container, item)
      case container
      when Array then container.include?(item)
      when Hash then item.is_a?(String) && container.key?(item)
      when String
        raise Error, "'in <string>' requires string as left operand" unless item.is_a?(String)
        container.include?(item)
      else
        raise Error, "argument of type '#{type_name(container)}' is not iterable"
      end
    end

    def compare_values(a, b)
      if (a.is_a?(Numeric) && b.is_a?(Numeric)) || (a.is_a?(String) && b.is_a?(String))
        a <=> b
      else
        raise Error, "cannot compare #{type_name(a)} and #{type_name(b)}"
      end
    end

    def truthy?(val)
      case val
      when nil, false then false
      when true then true
      when Integer, Float then val != 0
      when String, Array, Hash then !val.empty?
      else true
      end
    end

    def type_name(val)
      case val
      when nil then "NoneType"
      when true, false then "bool"
      when Integer then "int"
      when Float then "float"
      when String then "string"
      when Array then "list"
      when Hash then "dict"
      else "object"
      end
    end

    def format_val(val)
      case val
      when nil then "None"
      when true then "True"
      when false then "False"
      when String then val
      else val.to_s
      end
    end
  end
end
