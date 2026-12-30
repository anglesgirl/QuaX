part of 'media_grid_item.dart';
import 'package:quax/network/ech_image.dart';

class VideoGridItem extends MediaGridItem {
  const VideoGridItem({
    required super.tweetId,
    required super.username,
    required super.thumbnailUrl,
    required super.aspectRatio,
    required super.mediaIndex,
    required super.media,
  });

  @override
  Widget toWidget(BuildContext context) {
    return Stack(
      fit: StackFit.expand,
      alignment: Alignment.center,
      children: [
        ExtendedImage(
          image: EchNetworkImageProvider(thumbnailUrl),
          fit: BoxFit.cover,
        ),
        const PosterPlayButton(size: 40),
      ],
    );
  }
}