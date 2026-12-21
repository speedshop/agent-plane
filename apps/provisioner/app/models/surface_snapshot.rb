# frozen_string_literal: true

class SurfaceSnapshot < ActiveRecord::Base
  STATUSES = %w[candidate current superseded retired].freeze

  validates :snapshot_id, presence: true, uniqueness: true
  validates :surface_id, :project, :compartment, :runtime, presence: true
  validates :status, inclusion: {in: STATUSES}
end
