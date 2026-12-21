# frozen_string_literal: true

require "json"

class ComputeSurfaceRecord < ActiveRecord::Base
  self.table_name = "compute_surfaces"

  validates :surface_id, presence: true, uniqueness: true
  validates :descriptor_json, presence: true

  def to_compute_surface
    ComputeSurface.from_h(JSON.parse(descriptor_json))
  end
end
