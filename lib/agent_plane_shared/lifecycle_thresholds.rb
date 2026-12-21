# frozen_string_literal: true

class LifecycleThresholds
  DEFAULT_SANDBOX_IDLE_SUSPEND_SECONDS = 900
  DEFAULT_HARNESS_IDLE_SUSPEND_SECONDS = 1800
  DEFAULT_ARCHIVE_AFTER_SECONDS = 86_400
  DEFAULT_DISK_HIGH_WATER_PERCENT = 80
  DEFAULT_ARCHIVED_SESSION_REINVOCATION_POLICY = "refuse"
  ALLOWED_REINVOCATION_POLICIES = %w[refuse resume].freeze

  def self.plane_defaults(env: ENV)
    {
      sandbox_idle_suspend_seconds: positive_int_or(env["SANDBOX_IDLE_SUSPEND_SECONDS"], DEFAULT_SANDBOX_IDLE_SUSPEND_SECONDS),
      harness_idle_suspend_seconds: positive_int_or(env["HARNESS_IDLE_SUSPEND_SECONDS"], DEFAULT_HARNESS_IDLE_SUSPEND_SECONDS),
      archive_after_seconds: positive_int_or(env["ARCHIVE_AFTER_SECONDS"], DEFAULT_ARCHIVE_AFTER_SECONDS),
      disk_high_water_percent: percent_or(env["DISK_HIGH_WATER_PERCENT"], DEFAULT_DISK_HIGH_WATER_PERCENT),
      archived_session_reinvocation_policy: policy_or(env["ARCHIVED_SESSION_REINVOCATION_POLICY"], DEFAULT_ARCHIVED_SESSION_REINVOCATION_POLICY)
    }
  end

  def self.resolve(template: nil, surface: nil, env: ENV)
    defaults = plane_defaults(env: env)
    tpl = extract_template_overrides(template)
    surf = extract_surface_overrides(surface)

    {
      sandbox_idle_suspend_seconds: positive_int_or(
        tpl[:sandbox_idle_suspend_seconds] || surf[:sandbox_idle_suspend_seconds],
        defaults[:sandbox_idle_suspend_seconds]
      ),
      harness_idle_suspend_seconds: positive_int_or(
        tpl[:harness_idle_suspend_seconds] || surf[:harness_idle_suspend_seconds],
        defaults[:harness_idle_suspend_seconds]
      ),
      archive_after_seconds: positive_int_or(
        tpl[:archive_after_seconds] || surf[:archive_after_seconds],
        defaults[:archive_after_seconds]
      ),
      disk_high_water_percent: percent_or(
        surf[:disk_high_water_percent] || tpl[:disk_high_water_percent],
        defaults[:disk_high_water_percent]
      ),
      archived_session_reinvocation_policy: policy_or(
        tpl[:archived_session_reinvocation_policy],
        defaults[:archived_session_reinvocation_policy]
      )
    }
  end

  def self.extract_template_overrides(template)
    return {} if template.nil?

    raw = if template.respond_to?(:lifecycle)
      template.lifecycle
    elsif template.is_a?(Hash)
      template["lifecycle"] || template[:lifecycle] || template
    else
      {}
    end
    return {} unless raw.is_a?(Hash)

    h = raw.transform_keys(&:to_s)
    {
      sandbox_idle_suspend_seconds: h["sandbox_idle_suspend_seconds"],
      harness_idle_suspend_seconds: h["harness_idle_suspend_seconds"],
      archive_after_seconds: h["archive_after_seconds"],
      disk_high_water_percent: h["disk_high_water_percent"],
      archived_session_reinvocation_policy: h["archived_session_reinvocation_policy"] || h["archived_reinvocation"]
    }
  end
  private_class_method :extract_template_overrides

  def self.extract_surface_overrides(surface)
    return {} if surface.nil?

    resolved = if surface.is_a?(String)
      registry = begin
        Object.const_get(:ComputeSurfaceRegistry)
      rescue NameError
        nil
      end
      registry ? registry.default.find(surface) : nil
    else
      surface
    end
    return {} if resolved.nil?

    if resolved.is_a?(Hash)
      h = resolved.transform_keys(&:to_s)
      {
        sandbox_idle_suspend_seconds: h["sandbox_idle_suspend_seconds"],
        harness_idle_suspend_seconds: h["harness_idle_suspend_seconds"],
        archive_after_seconds: h["archive_after_seconds"],
        disk_high_water_percent: h["disk_high_water_percent"]
      }
    elsif resolved.respond_to?(:sandbox_idle_suspend_seconds) &&
        resolved.respond_to?(:harness_idle_suspend_seconds) &&
        resolved.respond_to?(:archive_after_seconds) &&
        resolved.respond_to?(:disk_high_water_percent)
      {
        sandbox_idle_suspend_seconds: resolved.sandbox_idle_suspend_seconds,
        harness_idle_suspend_seconds: resolved.harness_idle_suspend_seconds,
        archive_after_seconds: resolved.archive_after_seconds,
        disk_high_water_percent: resolved.disk_high_water_percent
      }
    else
      {}
    end
  end
  private_class_method :extract_surface_overrides

  def self.positive_int_or(value, fallback)
    return fallback if value.nil? || value.to_s.strip.empty?

    parsed = Integer(value.to_s, 10)
    parsed > 0 ? parsed : fallback
  rescue ArgumentError, TypeError
    fallback
  end
  private_class_method :positive_int_or

  def self.percent_or(value, fallback)
    return fallback if value.nil? || value.to_s.strip.empty?

    parsed = Integer(value.to_s, 10)
    (parsed >= 1 && parsed <= 100) ? parsed : fallback
  rescue ArgumentError, TypeError
    fallback
  end
  private_class_method :percent_or

  def self.policy_or(value, fallback)
    return fallback if value.nil?

    normalized = value.to_s.strip.downcase
    ALLOWED_REINVOCATION_POLICIES.include?(normalized) ? normalized : fallback
  end
  private_class_method :policy_or
end
