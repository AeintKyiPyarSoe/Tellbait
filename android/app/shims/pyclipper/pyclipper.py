"""
Stand-in for pyclipper, which has no Android build.

RapidOCR uses it for one thing: growing the box around a line of text with rounded corners.
Shapely, which RapidOCR needs anyway, can do the same.
"""

from shapely.geometry import Polygon

JT_ROUND = 1
ET_CLOSEDPOLYGON = 0


class PyclipperOffset:
    def __init__(self):
        self._path = []

    def AddPath(self, path, join_type, end_type):
        if join_type != JT_ROUND or end_type != ET_CLOSEDPOLYGON:
            raise NotImplementedError("Only closed polygons with rounded corners are supported")
        self._path = [(int(x), int(y)) for x, y in path]

    def Execute(self, distance):
        grown = Polygon(self._path).buffer(distance, 16)
        if grown.is_empty or grown.geom_type != "Polygon":
            return []
        return [[[round(x), round(y)] for x, y in grown.exterior.coords[:-1]]]
