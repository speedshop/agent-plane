# frozen_string_literal: true

class SealedSecret
  class LeakError < StandardError; end

  def initialize(raw_value)
    raise ArgumentError, "SealedSecret requires a non-empty String" unless raw_value.is_a?(String) && !raw_value.empty?

    @raw_value = raw_value.dup.freeze
    freeze
  end

  def expose
    raise ArgumentError, "SealedSecret#expose requires a block" unless block_given?

    yield @raw_value
  end

  def to_s
    raise LeakError, "SealedSecret cannot be converted to String; use #expose inside Broker egress only"
  end

  def to_str
    raise LeakError, "SealedSecret cannot be coerced to String; use #expose inside Broker egress only"
  end

  def as_json(*)
    raise LeakError, "SealedSecret cannot be serialized to JSON"
  end

  def to_json(*)
    raise LeakError, "SealedSecret cannot be serialized to JSON"
  end

  def inspect
    "#<SealedSecret [REDACTED]>"
  end
end
