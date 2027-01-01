"""Exercise the post-resize image check without Pillow or an Apple sysroot."""
import unittest

from check_stock_cache_guest import check_resized_controls


class Frame:
    size = (560, 420)
    mode = "RGBA"

    def __init__(self, color=(36, 184, 92, 255), background=(230, 230, 230, 255)):
        self.color = color
        self.background = background
        self.overrides = {}

    def getpixel(self, point):
        x, y = point
        # Map top-down pixels into the guest view's 56x40 Cocoa rectangle.
        inside = 488 <= x < 544 and 340 <= self.size[1] - 1 - y < 380
        return self.overrides.get(point, self.color if inside else self.background)


class ResizedControlsTests(unittest.TestCase):
    def test_clicked_view(self):
        check_resized_controls(Frame())

    def test_requires_new_geometry_and_alpha(self):
        for size, mode in (((480, 360), "RGBA"), ((560, 420), "RGB")):
            with self.subTest(size=size, mode=mode):
                frame = Frame()
                frame.size, frame.mode = size, mode
                with self.assertRaisesRegex(AssertionError, "size/mode"):
                    check_resized_controls(frame)

    def test_rejects_unclicked_transparent_and_uniform_frames(self):
        for frame in (Frame(color=(217, 41, 41, 255)), Frame(color=(36, 184, 92, 0)),
                      Frame(background=(36, 184, 92, 255))):
            with self.subTest(color=frame.color, background=frame.background):
                with self.assertRaisesRegex(AssertionError, "view color"):
                    check_resized_controls(frame)

    def test_click_and_both_corners_must_redraw(self):
        for point in ((516, 60), (492, 44), (539, 75)):
            with self.subTest(point=point):
                frame = Frame()
                frame.overrides[point] = frame.background
                with self.assertRaisesRegex(AssertionError, "view color"):
                    check_resized_controls(frame)


if __name__ == "__main__":
    unittest.main()
